"""Update manifests read for the device: release notes (API 1.21) and update checks (API 1.22)."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass, replace
from functools import partial
import json
import logging
import time
from typing import TYPE_CHECKING, Any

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

# (manifest_url, latest_version); a new URL or version is a new entry. An empty version is
# whatever version the URL serves now, as an update check asks for.
_ManifestKey = tuple[str, str]


@dataclass(slots=True)
class _CachedManifest:
    version: str
    name: str | None
    builds: dict[str, dict[str, Any]]  # chipFamily -> the build the device installs
    etag: str | None
    last_modified: str | None
    checked: float  # time.monotonic() of the last download or 304

    def summary(self, chip_family: str) -> str:
        return ota_field(self.builds.get(chip_family), "summary")


_manifest_cache: OrderedDict[_ManifestKey, _CachedManifest] = OrderedDict()
# Version each URL served at its last download, the cache entry an update check reads
_current: dict[str, str] = {}
# Download task and the (subscription, entity) pairs it will deliver to
_in_flight: dict[
    _ManifestKey,
    tuple[asyncio.Task[_CachedManifest | None], set[tuple[int, tuple[int, int]]]],
] = {}


def builds_from_manifest(manifest: Any) -> dict[str, dict[str, Any]]:
    """Return the build of each chip family in the manifest.

    The first build of a chip family wins, as it is the one the device installs.
    """
    if not isinstance(manifest, dict) or not isinstance(
        builds := manifest.get("builds"), list
    ):
        return {}
    chosen: dict[str, dict[str, Any]] = {}
    for build in builds:
        if isinstance(build, dict) and isinstance(chip := build.get("chipFamily"), str):
            chosen.setdefault(chip, build)
    return chosen


def ota_field(build: dict[str, Any] | None, field: str) -> str:
    """Return a string field of the build's ota object, or "" when it has none."""
    ota = build.get("ota") if build is not None else None
    value = ota.get(field) if isinstance(ota, dict) else None
    return value if isinstance(value, str) else ""


async def answer_update_check(request: UpdateCheckRequest) -> UpdateCheckResultRequest:
    """Return the manifest's build for the chip family; no latest_version when that fails."""
    reply = UpdateCheckResultRequest(key=request.key, device_id=request.device_id)
    url = request.manifest_url
    if not url.startswith(("https://", "http://")):
        return reply
    key: _ManifestKey = (url, "")
    if (cached := _cached(key)) is not None:
        _manifest_cache.move_to_end((url, cached.version))
    if cached is None or time.monotonic() - cached.checked >= REVALIDATE_INTERVAL:
        # Shielded: the download is shared with other checks of the same URL
        cached = await asyncio.shield(_start_fetch(key)[0])
    if cached is None:
        return reply
    build = cached.builds.get(request.chip_family)
    path = ota_field(build, "path")
    md5 = ota_field(build, "md5")
    # The device rejects a manifest without these, as it would its own download
    if cached.name is None or not path or not md5:
        _LOGGER.debug("%s has no build for %s", url, request.chip_family)
        return reply
    reply.latest_version = cached.version
    reply.title = cached.name
    reply.firmware_url = path  # the device resolves a relative path
    reply.md5 = md5
    reply.release_url = ota_field(build, "release_url")
    reply.release_summary = ota_field(build, "summary")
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


def _manifest_version(manifest: Any, url: str) -> str | None:
    """Return the version of a valid manifest; anything else is retried, not cached."""
    if (
        not isinstance(manifest, dict)
        or not isinstance(manifest.get("builds"), list)
        or not isinstance(version := manifest.get("version"), str)
        or not version
    ):
        _LOGGER.debug("%s is not a valid manifest", url)
        return None
    return version


def _cached(key: _ManifestKey) -> _CachedManifest | None:
    url, version = key
    if version:
        return _manifest_cache.get(key)
    if (current := _current.get(url)) is None:
        return None
    return _manifest_cache.get((url, current))


def _store(
    url: str,
    version: str,
    result: tuple[dict[str, Any], str | None, str | None],
    now: float,
) -> _CachedManifest:
    manifest, etag, last_modified = result
    name = manifest.get("name")
    entry = _CachedManifest(
        version,
        name if isinstance(name, str) else None,
        builds_from_manifest(manifest),
        etag,
        last_modified,
        now,
    )
    _manifest_cache[(url, version)] = entry
    _manifest_cache.move_to_end((url, version))
    _current[url] = version
    if len(_manifest_cache) > _CACHE_SIZE:
        old_url, old_version = _manifest_cache.popitem(last=False)[0]
        if _current.get(old_url) == old_version:
            del _current[old_url]
    return entry


async def _fetch(key: _ManifestKey) -> _CachedManifest | None:
    """Download the manifest for key again; a failure keeps the cached one until the next check."""
    url, version = key
    cached = _cached(key)
    try:
        result = await _download_manifest(
            url,
            cached.etag if cached else None,
            cached.last_modified if cached else None,
        )
    except ImportError:
        _LOGGER.debug("aiohttp is not installed; manifest %s skipped", url)
        # Cached without builds so release notes are not retried; a check (no version) is not cached
        result = ({"version": version, "builds": []}, None, None)
    except Exception as err:  # noqa: BLE001
        _LOGGER.debug("Failed to read manifest %s: %s", url, err)
        result = None
        if cached is None:
            return None  # not cached, so the next state or check tries again
    now = time.monotonic()
    if result is not None and (found := _manifest_version(result[0], url)) is not None:
        entry = _store(url, found, result, now)
        if not version or found == version:
            return entry
        # The manifest moved on; the device reports the new release on its next check
        _LOGGER.debug("Manifest %s is no longer for version %s", url, version)
    if cached is not None:
        cached.checked = now
    return cached


def _deliver(
    on_state: Callable[[EntityState], None],
    update_states: dict[tuple[int, int], UpdateState],
    state_key: tuple[int, int],
    key: _ManifestKey,
    chip_family: str,
    sent: str,
    task: asyncio.Task[_CachedManifest | None],
) -> None:
    if task.cancelled():
        return
    result = task.result()
    if (notes := result.summary(chip_family) if result else "") == sent:
        return
    # Send the newest state again, only if it still points at the same release
    current = update_states.get(state_key)
    if (
        current is None
        or current.release_summary
        or _manifest_key(current) != key
        or current.chip_family != chip_family
    ):
        return
    on_state(replace(current, release_summary=notes))  # type: ignore[type-var]


def _drop_in_flight(
    key: _ManifestKey, _task: asyncio.Task[_CachedManifest | None]
) -> None:
    _in_flight.pop(key, None)


def _start_fetch(
    key: _ManifestKey,
) -> tuple[asyncio.Task[_CachedManifest | None], set[tuple[int, tuple[int, int]]]]:
    """Return the download of key in flight, starting one if there is none."""
    if (pending := _in_flight.get(key)) is not None:
        return pending
    task = create_eager_task(_fetch(key))
    pending = (task, set())
    if not task.done():  # an eager start can finish at once, without aiohttp
        _in_flight[key] = pending
        task.add_done_callback(partial(_drop_in_flight, key))
    return pending


def _manifest_key(state: UpdateState) -> _ManifestKey:
    return (state.manifest_url, state.latest_version)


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
    if state.release_summary or not state.manifest_url.startswith(
        ("https://", "http://")
    ):
        update_states.pop(state_key, None)
        return state
    update_states[state_key] = state
    key = _manifest_key(state)
    sent = ""
    if (cached := _manifest_cache.get(key)) is not None:
        _manifest_cache.move_to_end(key)
        if sent := cached.summary(state.chip_family):
            state = replace(state, release_summary=sent)  # type: ignore[type-var]
        if time.monotonic() - cached.checked < REVALIDATE_INTERVAL:
            return state
    task, delivering = _start_fetch(key)
    # One delivery per subscription and entity; it sends whatever state is newest when the task ends
    if (target := (id(update_states), state_key)) in delivering:
        return state
    delivering.add(target)
    task.add_done_callback(
        partial(
            _deliver, on_state, update_states, state_key, key, state.chip_family, sent
        )
    )
    return state
