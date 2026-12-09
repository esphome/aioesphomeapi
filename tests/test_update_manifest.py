"""Release notes read from the update manifest when the device sends only its URL."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from aioesphomeapi import update_manifest
from aioesphomeapi.model import UpdateState
from aioesphomeapi.update_manifest import (
    release_notes_from_manifest,
    resolve_release_notes,
)

if TYPE_CHECKING:
    from collections.abc import Generator

URL = "https://example.invalid/manifest.json"
MANIFEST = {
    "name": "Device",
    "version": "2.0.0",
    "builds": [
        {"chipFamily": "ESP32", "ota": {"path": "a.bin", "summary": "for esp32"}},
        {"chipFamily": "ESP32-S3", "ota": {"path": "b.bin", "summary": "for s3"}},
    ],
}


def _state(**kwargs: Any) -> UpdateState:
    values: dict[str, Any] = {
        "key": 1,
        "latest_version": "2.0.0",
        "manifest_url": URL,
        "chip_family": "ESP32-S3",
    }
    values.update(kwargs)
    return UpdateState(**values)


@pytest.fixture(autouse=True)
def _clear_cache() -> Generator[None]:
    update_manifest._notes_cache.clear()
    update_manifest._in_flight.clear()
    yield
    update_manifest._notes_cache.clear()
    update_manifest._in_flight.clear()


@pytest.mark.parametrize(
    ("manifest", "chip_family", "notes"),
    [
        (MANIFEST, "ESP32-S3", "for s3"),
        (MANIFEST, "ESP32", "for esp32"),
        (MANIFEST, "ESP8266", ""),
        ({"builds": [{"chipFamily": "ESP32", "ota": {}}]}, "ESP32", ""),
        ({"builds": [{"chipFamily": "ESP32", "ota": "x"}]}, "ESP32", ""),
        ({"builds": [{"chipFamily": "ESP32", "ota": {"summary": 5}}]}, "ESP32", ""),
        ({"builds": "x"}, "ESP32", ""),
        ([], "ESP32", ""),
    ],
)
def test_release_notes_from_manifest(
    manifest: Any, chip_family: str, notes: str
) -> None:
    assert release_notes_from_manifest(manifest, chip_family) == notes


@pytest.mark.parametrize(
    "state",
    [
        _state(manifest_url=""),
        _state(release_summary="sent by the device"),
        _state(manifest_url="file:///etc/passwd"),
    ],
)
async def test_no_fetch(state: UpdateState) -> None:
    on_state = MagicMock()
    download = AsyncMock()
    with patch.object(update_manifest, "_download_manifest", download):
        assert resolve_release_notes(on_state, {}, state) is state
        await asyncio.sleep(0)
    download.assert_not_called()
    on_state.assert_not_called()


async def test_fetch_sends_the_state_again_and_caches() -> None:
    on_state = MagicMock()
    update_states: dict[tuple[int, int], UpdateState] = {}
    download = AsyncMock(return_value=MANIFEST)
    with patch.object(update_manifest, "_download_manifest", download):
        state = _state()
        assert resolve_release_notes(on_state, update_states, state) is state
        # A second state for the same release shares the download
        resolve_release_notes(on_state, update_states, state)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        download.assert_awaited_once_with(URL)
        on_state.assert_called_with(_state(release_summary="for s3"))

        # Later states for the same release come from the cache, with no download
        on_state.reset_mock()
        assert resolve_release_notes(on_state, update_states, _state()) == _state(
            release_summary="for s3"
        )
        await asyncio.sleep(0)
    download.assert_awaited_once()
    on_state.assert_not_called()


async def test_state_newer_than_the_download_is_not_overwritten() -> None:
    on_state = MagicMock()
    update_states: dict[tuple[int, int], UpdateState] = {}
    gate = asyncio.Event()

    async def download(url: str) -> Any:
        await gate.wait()
        return MANIFEST

    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, update_states, _state())
        # The update was installed: no release is offered any more
        resolve_release_notes(on_state, update_states, _state(manifest_url=""))
        gate.set()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    on_state.assert_not_called()


async def test_device_id_keeps_entities_apart() -> None:
    on_state = MagicMock()
    update_states: dict[tuple[int, int], UpdateState] = {}
    with patch.object(
        update_manifest, "_download_manifest", AsyncMock(return_value=MANIFEST)
    ):
        resolve_release_notes(on_state, update_states, _state(device_id=1))
        resolve_release_notes(on_state, update_states, _state(device_id=2))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    assert {call.args[0].device_id for call in on_state.call_args_list} == {1, 2}


async def test_failed_download_is_retried_on_the_next_state() -> None:
    on_state = MagicMock()
    download = AsyncMock(side_effect=[OSError("offline"), MANIFEST])
    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, {}, _state())
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        on_state.assert_not_called()
        resolve_release_notes(on_state, {}, _state())
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    assert download.await_count == 2
    on_state.assert_called_once_with(_state(release_summary="for s3"))


async def test_without_aiohttp_nothing_is_sent_or_retried() -> None:
    on_state = MagicMock()
    download = AsyncMock(side_effect=ImportError)
    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, {}, _state())
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert resolve_release_notes(on_state, {}, _state()) == _state()
    download.assert_awaited_once()
    on_state.assert_not_called()


async def test_download_manifest() -> None:
    body = json.dumps(MANIFEST).encode()

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/big.json":
            return web.Response(body=b" " * (update_manifest.MAX_MANIFEST_BYTES + 1))
        if request.path == "/missing.json":
            return web.Response(status=404)
        return web.Response(body=body, content_type="text/plain")

    app = web.Application()
    app.router.add_get("/{name}", handler)
    async with TestServer(app) as server:
        assert (
            await update_manifest._download_manifest(
                str(server.make_url("/manifest.json"))
            )
            == MANIFEST
        )
        with pytest.raises(ValueError, match="larger than"):
            await update_manifest._download_manifest(str(server.make_url("/big.json")))
        with pytest.raises(Exception, match="404"):
            await update_manifest._download_manifest(
                str(server.make_url("/missing.json"))
            )
