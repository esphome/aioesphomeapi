"""Update checks the client answers for the device from its update manifest (API 1.21)."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass, field
from functools import cache, partial
from importlib.util import find_spec
import json
import logging
from typing import TYPE_CHECKING, Any, NamedTuple

from .api_pb2 import UpdateCheckResultRequest  # type: ignore[attr-defined]
from .util import create_eager_task

if TYPE_CHECKING:
    from .api_pb2 import UpdateCheckRequest  # type: ignore[attr-defined]

_LOGGER = logging.getLogger(__name__)

FETCH_TIMEOUT = 30.0
MAX_MANIFEST_BYTES = 256 * 1024
# The device closes the connection on a larger message (8 KiB on an ESP8266)
MAX_REPLY_BYTES = 8000
_CACHE_SIZE = 32


class _Build(NamedTuple):
    path: str
    md5: str
    release_url: str
    summary: str


@dataclass(slots=True)
class _CachedManifest:
    version: str  # "" for a manifest that is not valid
    name: str | None
    builds: dict[str, _Build]  # chipFamily -> the build the device installs
    etag: str | None
    last_modified: str | None
    warned: set[str] = field(default_factory=set)  # chip families already logged


# The last download of each manifest URL, revalidated with a conditional GET on every check
_manifest_cache: OrderedDict[str, _CachedManifest] = OrderedDict()
_in_flight: dict[str, asyncio.Task[_CachedManifest | None]] = {}


@cache
def aiohttp_available() -> bool:
    """Return whether aiohttp, which downloads the manifests, is installed."""
    return find_spec("aiohttp") is not None


async def answer_update_check(
    request: UpdateCheckRequest,
) -> tuple[UpdateCheckResultRequest, str]:
    """Return the reply to an update check and the release notes of its build.

    The reply has no latest_version when the check failed, and release notes only when the
    device asked for them.
    """
    reply = UpdateCheckResultRequest(key=request.key, device_id=request.device_id)
    url = request.manifest_url
    if not url.startswith(("https://", "http://")):
        _LOGGER.debug("Update manifest URL %s is not http or https", url)
        return reply, ""
    # Shielded: the download is shared with other checks of the same URL
    if (manifest := await asyncio.shield(_start_fetch(url))) is None:
        return reply, ""
    chip_family = request.chip_family
    build = manifest.builds.get(chip_family)
    # The device needs these, as from its own download
    if (
        not manifest.version
        or manifest.name is None
        or build is None
        or not build.path
        or not build.md5
    ):
        if chip_family not in manifest.warned:
            manifest.warned.add(chip_family)
            _LOGGER.warning(
                "Update manifest %s has no name, version, or build for %s with an ota path and md5",
                url,
                chip_family,
            )
        return reply, ""
    reply.latest_version = manifest.version
    reply.title = manifest.name
    reply.firmware_url = build.path  # the device resolves a relative path
    reply.md5 = build.md5
    reply.release_url = build.release_url
    if request.want_summary:
        reply.release_summary = build.summary
        if reply.ByteSize() > MAX_REPLY_BYTES:
            reply.release_summary = ""  # the device does without the notes
    if reply.ByteSize() > MAX_REPLY_BYTES:
        _LOGGER.warning("Update manifest %s has fields too long for the device", url)
        return UpdateCheckResultRequest(
            key=request.key, device_id=request.device_id
        ), ""
    return reply, build.summary


async def _download_manifest(
    url: str, etag: str | None, last_modified: str | None
) -> tuple[Any, str | None, str | None] | None:
    """Return the manifest with its ETag and Last-Modified, or None when unchanged (304)."""
    import aiohttp  # noqa: PLC0415

    headers = {}
    if etag is not None:
        headers["If-None-Match"] = etag
    if last_modified is not None:
        headers["If-Modified-Since"] = last_modified
    timeout = aiohttp.ClientTimeout(total=FETCH_TIMEOUT)
    async with (
        aiohttp.ClientSession(timeout=timeout) as session,
        session.get(url, headers=headers) as resp,
    ):
        if resp.status == 304:
            return None
        resp.raise_for_status()
        body = bytearray()
        async for chunk in resp.content.iter_any():
            body += chunk
            if len(body) > MAX_MANIFEST_BYTES:
                msg = f"manifest is larger than {MAX_MANIFEST_BYTES} bytes"
                raise ValueError(msg)
        etag = resp.headers.get("ETag")
        last_modified = resp.headers.get("Last-Modified")
    return json.loads(body), etag, last_modified


def _ota_field(ota: Any, name: str) -> str:
    value = ota.get(name) if isinstance(ota, dict) else None
    return value if isinstance(value, str) else ""


def _builds_from_manifest(manifest: dict[str, Any]) -> dict[str, _Build]:
    """Return the build of each chip family in the manifest.

    The first build of a chip family wins, as it is the one the device installs.
    """
    chosen: dict[str, _Build] = {}
    for build in manifest["builds"]:
        if (
            isinstance(build, dict)
            and isinstance(chip := build.get("chipFamily"), str)
            and chip not in chosen
        ):
            ota = build.get("ota")
            chosen[chip] = _Build(
                _ota_field(ota, "path"),
                _ota_field(ota, "md5"),
                _ota_field(ota, "release_url"),
                _ota_field(ota, "summary"),
            )
    return chosen


def _parse_manifest(
    manifest: Any, etag: str | None, last_modified: str | None
) -> _CachedManifest:
    # Kept even when not valid, so a check of an unchanged manifest is a 304 that logs nothing new
    if (
        not isinstance(manifest, dict)
        or not isinstance(manifest.get("builds"), list)
        or not isinstance(version := manifest.get("version"), str)
    ):
        return _CachedManifest("", None, {}, etag, last_modified)
    name = manifest.get("name")
    return _CachedManifest(
        version,
        name if isinstance(name, str) else None,
        _builds_from_manifest(manifest),
        etag,
        last_modified,
    )


async def _fetch(url: str) -> _CachedManifest | None:
    """Download the manifest, or None when that fails."""
    cached = _manifest_cache.get(url)
    try:
        result = await _download_manifest(
            url,
            cached.etag if cached else None,
            cached.last_modified if cached else None,
        )
    except Exception as err:  # noqa: BLE001
        # The device shows the failed check as a warning
        _LOGGER.debug("Failed to download update manifest %s: %s", url, err)
        return None
    if result is None:  # unchanged
        if cached is not None:
            _manifest_cache.move_to_end(url)
        return cached
    entry = _manifest_cache[url] = _parse_manifest(*result)
    _manifest_cache.move_to_end(url)
    if len(_manifest_cache) > _CACHE_SIZE:
        _manifest_cache.popitem(last=False)
    return entry


def _drop_in_flight(url: str, _task: asyncio.Task[_CachedManifest | None]) -> None:
    _in_flight.pop(url, None)


def _start_fetch(url: str) -> asyncio.Task[_CachedManifest | None]:
    """Return the download of url in flight, starting one if there is none."""
    if (task := _in_flight.get(url)) is not None:
        return task
    task = create_eager_task(_fetch(url))
    if not task.done():
        _in_flight[url] = task
        task.add_done_callback(partial(_drop_in_flight, url))
    return task
