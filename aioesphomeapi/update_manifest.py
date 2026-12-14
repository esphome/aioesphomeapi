"""Update manifests read for the device: release notes (API 1.21) and update checks (API 1.22)."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass, replace
from functools import cache, partial
from importlib.util import find_spec
import json
import logging
import time
from typing import TYPE_CHECKING, Any, NamedTuple

from .api_pb2 import UpdateCheckResultRequest  # type: ignore[attr-defined]
from .util import create_eager_task

if TYPE_CHECKING:
    from collections.abc import Callable

    from .api_pb2 import UpdateCheckRequest  # type: ignore[attr-defined]
    from .model import EntityState, UpdateState

_LOGGER = logging.getLogger(__name__)

FETCH_TIMEOUT = 30.0
MAX_MANIFEST_BYTES = 256 * 1024
# A cached manifest is checked again (a conditional GET) at most this often
REVALIDATE_INTERVAL = 3600.0
_CACHE_SIZE = 32


class _Build(NamedTuple):
    path: str
    md5: str
    release_url: str
    summary: str


@dataclass(slots=True)
class _CachedManifest:
    version: str
    name: str | None
    builds: dict[str, _Build]  # chipFamily -> the build the device installs
    etag: str | None
    last_modified: str | None
    checked: float  # time.monotonic() of the last download or 304


# What each manifest URL served at its last download
_manifest_cache: OrderedDict[str, _CachedManifest] = OrderedDict()
# Download task and the (subscription, entity, version) it will deliver release notes to
_in_flight: dict[
    str,
    tuple[asyncio.Task[_CachedManifest | None], set[tuple[int, tuple[int, int], str]]],
] = {}


@cache
def aiohttp_available() -> bool:
    """Return whether aiohttp, which downloads the manifests, is installed."""
    return find_spec("aiohttp") is not None


async def answer_update_check(request: UpdateCheckRequest) -> UpdateCheckResultRequest:
    """Return the manifest's build for the chip family; no latest_version when that fails."""
    reply = UpdateCheckResultRequest(key=request.key, device_id=request.device_id)
    url = request.manifest_url
    if not _is_http(url):
        return reply
    cached, fresh = _lookup(url)
    if not fresh:
        # Shielded: the download is shared with other checks of the same URL
        cached = await asyncio.shield(_start_fetch(url)[0])
    if cached is None or cached.name is None:
        return reply
    build = cached.builds.get(request.chip_family)
    # The device rejects a manifest without these, as it would its own download
    if build is None or not build.path or not build.md5:
        _LOGGER.debug("%s has no build for %s", url, request.chip_family)
        return reply
    reply.latest_version = cached.version
    reply.title = cached.name
    reply.firmware_url = build.path  # the device resolves a relative path
    reply.md5 = build.md5
    reply.release_url = build.release_url
    reply.release_summary = build.summary
    return reply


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


def _is_http(url: str) -> bool:
    return url.startswith(("https://", "http://"))


def _ota_field(ota: Any, field: str) -> str:
    value = ota.get(field) if isinstance(ota, dict) else None
    return value if isinstance(value, str) else ""


def _builds_from_manifest(manifest: Any) -> dict[str, _Build]:
    """Return the build of each chip family in the manifest.

    The first build of a chip family wins, as it is the one the device installs.
    """
    if not isinstance(manifest, dict) or not isinstance(
        builds := manifest.get("builds"), list
    ):
        return {}
    chosen: dict[str, _Build] = {}
    for build in builds:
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


def _manifest_version(manifest: Any) -> str | None:
    """Return the version of a manifest; "" for the placeholder kept without aiohttp."""
    if not isinstance(manifest, dict) or not isinstance(manifest.get("builds"), list):
        return None
    version = manifest.get("version")
    return version if isinstance(version, str) else None


def _lookup(url: str) -> tuple[_CachedManifest | None, bool]:
    """Return the cached manifest of url and whether it is fresh enough to skip a recheck."""
    if (cached := _manifest_cache.get(url)) is None:
        return None, False
    _manifest_cache.move_to_end(url)
    return cached, time.monotonic() - cached.checked < REVALIDATE_INTERVAL


def _store(url: str, entry: _CachedManifest) -> _CachedManifest:
    _manifest_cache[url] = entry
    _manifest_cache.move_to_end(url)
    if len(_manifest_cache) > _CACHE_SIZE:
        _manifest_cache.popitem(last=False)
    return entry


async def _fetch(url: str) -> _CachedManifest | None:
    """Download the manifest again; a failure keeps the cached one until the next check."""
    cached = _manifest_cache.get(url)
    try:
        result = await _download_manifest(
            url,
            cached.etag if cached else None,
            cached.last_modified if cached else None,
        )
    except ImportError:
        _LOGGER.debug("aiohttp is not installed; manifest %s skipped", url)
        result = ({"version": "", "builds": []}, None, None)  # cached, not retried
    except Exception as err:  # noqa: BLE001
        _LOGGER.debug("Failed to read manifest %s: %s", url, err)
        result = None
    now = time.monotonic()
    if result is not None and (version := _manifest_version(result[0])) is not None:
        manifest, etag, last_modified = result
        name = manifest.get("name")
        return _store(
            url,
            _CachedManifest(
                version,
                name if isinstance(name, str) else None,
                _builds_from_manifest(manifest),
                etag,
                last_modified,
                now,
            ),
        )
    if result is not None:
        _LOGGER.debug("%s is not a valid manifest", url)
    # Unchanged (304), failed or invalid: a cached manifest stays until the next check
    if cached is not None:
        cached.checked = now
    return cached


def _deliver(
    on_state: Callable[[EntityState], None],
    update_states: dict[tuple[int, int], UpdateState],
    state_key: tuple[int, int],
    key: tuple[str, str],
    chip_family: str,
    sent: str,
    task: asyncio.Task[_CachedManifest | None],
) -> None:
    if task.cancelled():
        return
    result = task.result()
    # A manifest for another release keeps what was sent; the device reports it on its next check
    if result is None or result.version != key[1]:
        return
    build = result.builds.get(chip_family)
    if (notes := build.summary if build else "") == sent:
        return
    # Send the newest state again, only if it still points at the same release
    current = update_states.get(state_key)
    if (
        current is None
        or current.release_summary
        or (current.manifest_url, current.latest_version) != key
        or current.chip_family != chip_family
    ):
        return
    on_state(replace(current, release_summary=notes))  # type: ignore[type-var]


def _drop_in_flight(url: str, _task: asyncio.Task[_CachedManifest | None]) -> None:
    _in_flight.pop(url, None)


def _start_fetch(
    url: str,
) -> tuple[asyncio.Task[_CachedManifest | None], set[tuple[int, tuple[int, int], str]]]:
    """Return the download of url in flight, starting one if there is none."""
    if (pending := _in_flight.get(url)) is not None:
        return pending
    task = create_eager_task(_fetch(url))
    pending = (task, set())
    if not task.done():  # an eager start can finish at once, without aiohttp
        _in_flight[url] = pending
        task.add_done_callback(partial(_drop_in_flight, url))
    return pending


def resolve_release_notes(
    on_state: Callable[[EntityState], None],
    update_states: dict[tuple[int, int], UpdateState],
    state: UpdateState,
) -> UpdateState:
    """Return state with cached release notes; download them when missing or due a recheck.

    A download that finds new notes sends the newest state again with them.
    """
    state_key = (state.key, state.device_id)
    # The device leaves out the manifest while it installs; keep the notes of the release being installed
    if (
        state.in_progress
        and not state.manifest_url
        and not state.release_summary
        and (previous := update_states.get(state_key)) is not None
        and previous.current_version == state.current_version
        and previous.latest_version == state.latest_version
    ):
        state = replace(  # type: ignore[type-var]
            state, manifest_url=previous.manifest_url, chip_family=previous.chip_family
        )
    if state.release_summary or not _is_http(state.manifest_url):
        update_states.pop(state_key, None)
        return state
    update_states[state_key] = state
    url = state.manifest_url
    version = state.latest_version
    sent = ""
    cached, fresh = _lookup(url)
    # Notes only for the release the manifest offers; the device reports another on its next check
    if (
        cached is not None
        and cached.version == version
        and (build := cached.builds.get(state.chip_family)) is not None
        and (sent := build.summary)
    ):
        state = replace(state, release_summary=sent)  # type: ignore[type-var]
    if fresh:
        return state
    task, delivering = _start_fetch(url)
    # One delivery per subscription, entity and release; it sends the newest state when the task ends
    if (target := (id(update_states), state_key, version)) in delivering:
        return state
    delivering.add(target)
    task.add_done_callback(
        partial(
            _deliver,
            on_state,
            update_states,
            state_key,
            (url, version),
            state.chip_family,
            sent,
        )
    )
    return state
