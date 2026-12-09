"""Release notes for update states that carry the manifest URL instead (API 1.21)."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, replace
from functools import partial
import json
import logging
import time
from typing import TYPE_CHECKING, Any

from .util import create_eager_task

if TYPE_CHECKING:
    import asyncio
    from collections.abc import Callable

    from .model import EntityState, UpdateState

_LOGGER = logging.getLogger(__name__)

FETCH_TIMEOUT = 30.0
MAX_MANIFEST_BYTES = 256 * 1024
# A cached manifest is checked again (a conditional GET) at most this often
REVALIDATE_INTERVAL = 3600.0
_CACHE_SIZE = 32

# (manifest_url, latest_version); a new URL or version is a new entry
_ManifestKey = tuple[str, str]


@dataclass(slots=True)
class _CachedManifest:
    summaries: dict[str, str]  # chipFamily -> ota.summary
    etag: str | None
    last_modified: str | None
    checked: float  # time.monotonic() of the last download or 304


_manifest_cache: OrderedDict[_ManifestKey, _CachedManifest] = OrderedDict()
# Download task and the (subscription, entity) pairs it will deliver to
_in_flight: dict[
    _ManifestKey, tuple[asyncio.Task[dict[str, str]], set[tuple[int, tuple[int, int]]]]
] = {}


def summaries_from_manifest(manifest: Any) -> dict[str, str]:
    """Return ota.summary of each build in the manifest, by chipFamily.

    The first build of a chip family wins even without notes, as it is the one the device installs.
    """
    if not isinstance(manifest, dict) or not isinstance(
        builds := manifest.get("builds"), list
    ):
        return {}
    summaries: dict[str, str] = {}
    seen: set[str] = set()
    for build in builds:
        if not isinstance(build, dict) or not isinstance(
            chip := build.get("chipFamily"), str
        ):
            continue
        if chip in seen:
            continue
        seen.add(chip)
        ota = build.get("ota")
        summary = ota.get("summary") if isinstance(ota, dict) else None
        if isinstance(summary, str) and summary:
            summaries[chip] = summary
    return summaries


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


def _is_manifest_for(manifest: Any, url: str, version: str) -> bool:
    """Whether manifest is a manifest for version; anything else is retried, not cached."""
    if not isinstance(manifest, dict) or not isinstance(manifest.get("builds"), list):
        _LOGGER.debug("%s is not a valid manifest", url)
        return False
    if manifest.get("version") != version:
        # The manifest moved on; the device reports the new release on its next check
        _LOGGER.debug("Manifest %s is no longer for version %s", url, version)
        return False
    return True


async def _fetch_summaries(key: _ManifestKey) -> dict[str, str]:
    url = key[0]
    cached = _manifest_cache.get(key)
    try:
        result = await _download_manifest(
            url,
            cached.etag if cached else None,
            cached.last_modified if cached else None,
        )
    except ImportError:
        _LOGGER.debug("aiohttp is not installed; release notes from %s skipped", url)
        result = ({"version": key[1], "builds": []}, None, None)
    except Exception as err:  # noqa: BLE001
        _LOGGER.debug("Failed to read release notes from %s: %s", url, err)
        if cached is None:
            return {}  # not cached, so the next state tries again
        result = None  # keep the cached notes until the next check
    if result is not None and not _is_manifest_for(result[0], url, key[1]):
        if cached is None:
            return {}  # not cached, so the next state tries again
        result = None
    now = time.monotonic()
    if result is None and cached is not None:
        cached.checked = now
        return cached.summaries
    manifest, etag, last_modified = result or ({}, None, None)
    summaries = summaries_from_manifest(manifest)
    if cached is not None:
        cached.summaries, cached.etag, cached.last_modified = (
            summaries,
            etag,
            last_modified,
        )
        cached.checked = now
    else:
        _manifest_cache[key] = _CachedManifest(summaries, etag, last_modified, now)
        if len(_manifest_cache) > _CACHE_SIZE:
            _manifest_cache.popitem(last=False)
    return summaries


def _deliver(
    on_state: Callable[[EntityState], None],
    update_states: dict[tuple[int, int], UpdateState],
    state_key: tuple[int, int],
    key: _ManifestKey,
    chip_family: str,
    sent: str,
    task: asyncio.Task[dict[str, str]],
) -> None:
    if task.cancelled():
        return
    if (notes := task.result().get(chip_family, "")) == sent:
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


def _drop_in_flight(key: _ManifestKey, _task: asyncio.Task[dict[str, str]]) -> None:
    _in_flight.pop(key, None)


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
        if sent := cached.summaries.get(state.chip_family, ""):
            state = replace(state, release_summary=sent)  # type: ignore[type-var]
        if time.monotonic() - cached.checked < REVALIDATE_INTERVAL:
            return state
    if (pending := _in_flight.get(key)) is None:
        task = create_eager_task(_fetch_summaries(key))
        delivering: set[tuple[int, tuple[int, int]]] = set()
        if not task.done():  # an eager start can finish at once, without aiohttp
            _in_flight[key] = (task, delivering)
            task.add_done_callback(partial(_drop_in_flight, key))
    else:
        task, delivering = pending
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
