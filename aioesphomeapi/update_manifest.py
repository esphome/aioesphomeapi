"""Release notes for update entities that send their manifest URL instead of the notes.

From API 1.21 a device without MQTT does not keep the release notes in RAM. Its update
state carries the manifest URL and chip family instead; the notes are read from the
manifest here and the state is sent to the subscriber again with release_summary set.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import replace
from functools import partial
import json
import logging
from typing import TYPE_CHECKING, Any

from .util import create_eager_task

if TYPE_CHECKING:
    import asyncio
    from collections.abc import Callable

    from .model import EntityState, UpdateState

_LOGGER = logging.getLogger(__name__)

FETCH_TIMEOUT = 30.0
MAX_MANIFEST_BYTES = 256 * 1024
_CACHE_SIZE = 32

# (manifest_url, chip_family, latest_version) -> release notes
_notes_cache: OrderedDict[tuple[str, str, str], str] = OrderedDict()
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


async def _download_manifest(url: str) -> Any:
    """Download and decode the manifest; aiohttp is imported only when it is needed."""
    import aiohttp  # noqa: PLC0415

    timeout = aiohttp.ClientTimeout(total=FETCH_TIMEOUT)
    async with (
        aiohttp.ClientSession(timeout=timeout) as session,
        session.get(url) as resp,
    ):
        resp.raise_for_status()
        body = bytearray()
        async for chunk in resp.content.iter_any():
            body += chunk
            if len(body) > MAX_MANIFEST_BYTES:
                msg = f"manifest is larger than {MAX_MANIFEST_BYTES} bytes"
                raise ValueError(msg)
    return json.loads(body)


async def _fetch_release_notes(cache_key: tuple[str, str, str]) -> str:
    url, chip_family, _ = cache_key
    try:
        notes = release_notes_from_manifest(await _download_manifest(url), chip_family)
    except ImportError:
        _LOGGER.debug("aiohttp is not installed; release notes from %s skipped", url)
        notes = ""
    except Exception as err:  # noqa: BLE001
        _LOGGER.debug("Failed to read release notes from %s: %s", url, err)
        return ""  # not cached, so the next state tries again
    _notes_cache[cache_key] = notes
    if len(_notes_cache) > _CACHE_SIZE:
        _notes_cache.popitem(last=False)
    return notes


def _deliver(
    on_state: Callable[[EntityState], None],
    update_states: dict[tuple[int, int], UpdateState],
    state_key: tuple[int, int],
    cache_key: tuple[str, str, str],
    task: asyncio.Task[str],
) -> None:
    if task.cancelled() or not (notes := task.result()):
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
    """Return state with cached release notes, or start a fetch that sends it again with them."""
    state_key = (state.key, state.device_id)
    update_states[state_key] = state
    if state.release_summary or not state.manifest_url.startswith(
        ("https://", "http://")
    ):
        return state
    cache_key = _cache_key(state)
    if (notes := _notes_cache.get(cache_key)) is not None:
        return replace(state, release_summary=notes) if notes else state  # type: ignore[type-var]
    if (task := _in_flight.get(cache_key)) is None:
        task = create_eager_task(_fetch_release_notes(cache_key))
        if not task.done():  # an eager start can finish at once, without aiohttp
            _in_flight[cache_key] = task
            task.add_done_callback(partial(_drop_in_flight, cache_key))
    task.add_done_callback(
        partial(_deliver, on_state, update_states, state_key, cache_key)
    )
    return state
