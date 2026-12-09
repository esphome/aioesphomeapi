"""Release notes for update entities that send their manifest URL instead of the notes.

From API 1.21 a device without MQTT does not keep the release notes in RAM. Its update
state carries the manifest URL and chip family instead; the notes are read from the
manifest here and the state is sent to the subscriber again with release_summary set.
"""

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


@dataclass(slots=True)
class _CachedNotes:
    notes: str
    etag: str | None
    last_modified: str | None
    checked: float  # time.monotonic() of the last download or 304


# (manifest_url, chip_family, latest_version) -> notes; a new URL, chip or version is a new entry
_notes_cache: OrderedDict[tuple[str, str, str], _CachedNotes] = OrderedDict()
_in_flight: dict[tuple[str, str, str], asyncio.Task[str]] = {}


def release_notes_from_manifest(manifest: Any, chip_family: str) -> str:
    """Return ota.summary of the build for chip_family, or "" when there is none."""
    if not isinstance(manifest, dict) or not isinstance(
        builds := manifest.get("builds"), list
    ):
        return ""
    for build in builds:
        if isinstance(build, dict) and build.get("chipFamily") == chip_family:
            ota = build.get("ota")
            summary = ota.get("summary") if isinstance(ota, dict) else None
            return summary if isinstance(summary, str) else ""
    return ""


async def _download_manifest(
    url: str, etag: str | None, last_modified: str | None
) -> tuple[Any, str | None, str | None] | None:
    """Return the manifest with its ETag and Last-Modified, or None when unchanged (304).

    aiohttp is imported only here, when a manifest is needed.
    """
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


async def _fetch_release_notes(cache_key: tuple[str, str, str]) -> str:
    url, chip_family, _ = cache_key
    cached = _notes_cache.get(cache_key)
    try:
        result = await _download_manifest(
            url,
            cached.etag if cached else None,
            cached.last_modified if cached else None,
        )
    except ImportError:
        _LOGGER.debug("aiohttp is not installed; release notes from %s skipped", url)
        result = ({}, None, None)
    except Exception as err:  # noqa: BLE001
        _LOGGER.debug("Failed to read release notes from %s: %s", url, err)
        if cached is None:
            return ""  # not cached, so the next state tries again
        result = None  # keep the cached notes until the next check
    now = time.monotonic()
    if result is None and cached is not None:
        cached.checked = now
        return cached.notes
    manifest, etag, last_modified = result or ({}, None, None)
    notes = release_notes_from_manifest(manifest, chip_family)
    if cached is not None:
        cached.notes, cached.etag, cached.last_modified, cached.checked = (
            notes,
            etag,
            last_modified,
            now,
        )
    else:
        _notes_cache[cache_key] = _CachedNotes(notes, etag, last_modified, now)
        if len(_notes_cache) > _CACHE_SIZE:
            _notes_cache.popitem(last=False)
    return notes


def _deliver(
    on_state: Callable[[EntityState], None],
    update_states: dict[tuple[int, int], UpdateState],
    state_key: tuple[int, int],
    cache_key: tuple[str, str, str],
    sent: str,
    task: asyncio.Task[str],
) -> None:
    if task.cancelled() or (notes := task.result()) == sent or not notes:
        return
    # Send the newest state again, only if it still points at the same release
    current = update_states.get(state_key)
    if current is None or current.release_summary or _cache_key(current) != cache_key:
        return
    on_state(replace(current, release_summary=notes))  # type: ignore[type-var]


def _drop_in_flight(cache_key: tuple[str, str, str], _task: asyncio.Task[str]) -> None:
    _in_flight.pop(cache_key, None)


def _cache_key(state: UpdateState) -> tuple[str, str, str]:
    return (state.manifest_url, state.chip_family, state.latest_version)


def resolve_release_notes(
    on_state: Callable[[EntityState], None],
    update_states: dict[tuple[int, int], UpdateState],
    state: UpdateState,
) -> UpdateState:
    """Return state with cached release notes; download them when missing or due a recheck.

    A download that finds new notes sends the newest state again with them.
    """
    state_key = (state.key, state.device_id)
    update_states[state_key] = state
    if state.release_summary or not state.manifest_url.startswith(
        ("https://", "http://")
    ):
        return state
    cache_key = _cache_key(state)
    sent = ""
    if (cached := _notes_cache.get(cache_key)) is not None:
        _notes_cache.move_to_end(cache_key)
        sent = cached.notes
        if sent:
            state = replace(state, release_summary=sent)  # type: ignore[type-var]
        if time.monotonic() - cached.checked < REVALIDATE_INTERVAL:
            return state
    if (task := _in_flight.get(cache_key)) is None:
        task = create_eager_task(_fetch_release_notes(cache_key))
        if not task.done():  # an eager start can finish at once, without aiohttp
            _in_flight[cache_key] = task
            task.add_done_callback(partial(_drop_in_flight, cache_key))
    task.add_done_callback(
        partial(_deliver, on_state, update_states, state_key, cache_key, sent)
    )
    return state
