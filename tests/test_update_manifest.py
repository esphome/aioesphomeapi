"""Release notes and update checks read from the device's update manifest."""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from aioesphomeapi import update_manifest
from aioesphomeapi.api_pb2 import UpdateCheckRequest, UpdateCheckResultRequest  # type: ignore[attr-defined]
from aioesphomeapi.model import UpdateState
from aioesphomeapi.update_manifest import (
    _builds_from_manifest,
    answer_update_check,
    resolve_release_notes,
)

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


async def _settle() -> None:
    """Let the download task and its done callbacks run."""
    await asyncio.sleep(0)
    await asyncio.sleep(0)


def _gated_download(manifest: Any = MANIFEST) -> tuple[asyncio.Event, AsyncMock]:
    """Return a download of manifest that waits for the gate to be set."""
    gate = asyncio.Event()

    async def download(url: str, *_: str | None) -> Any:
        await gate.wait()
        return manifest, None, None

    return gate, AsyncMock(side_effect=download)


def _cached_summary(chip_family: str) -> str:
    build = update_manifest._manifest_cache[URL].builds.get(chip_family)
    return build.summary if build else ""


@pytest.mark.parametrize(
    ("manifest", "summaries"),
    [
        (MANIFEST, {"ESP32": "for esp32", "ESP32-S3": "for s3"}),
        ({"builds": [{"chipFamily": "ESP32", "ota": {}}]}, {}),
        ({"builds": [{"chipFamily": "ESP32", "ota": "x"}]}, {}),
        ({"builds": [{"chipFamily": "ESP32", "ota": {"summary": 5}}]}, {}),
        ({"builds": [{"ota": {"summary": "no chip"}}, "x"]}, {}),
        ({"builds": "x"}, {}),
        ([], {}),
        # The device installs the first build of its chip family, so a later one's notes are not its notes
        (
            {
                "builds": [
                    {"chipFamily": "ESP32", "ota": {"path": "a.bin"}},
                    {"chipFamily": "ESP32", "ota": {"summary": "other build"}},
                ]
            },
            {},
        ),
    ],
)
def test_summaries_of_the_builds(manifest: Any, summaries: dict[str, str]) -> None:
    assert {
        chip: summary
        for chip, build in _builds_from_manifest(manifest).items()
        if (summary := build.summary)
    } == summaries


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
    download = AsyncMock(return_value=(MANIFEST, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        state = _state()
        assert resolve_release_notes(on_state, update_states, state) is state
        # A second state for the same release shares the download
        resolve_release_notes(on_state, update_states, state)
        await _settle()
        download.assert_awaited_once_with(URL, None, None)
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
    gate, download = _gated_download()
    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, update_states, _state())
        # The update was installed: no release is offered any more
        resolve_release_notes(on_state, update_states, _state(manifest_url=""))
        gate.set()
        await _settle()
    on_state.assert_not_called()


async def test_device_id_keeps_entities_apart() -> None:
    on_state = MagicMock()
    update_states: dict[tuple[int, int], UpdateState] = {}
    with patch.object(
        update_manifest,
        "_download_manifest",
        AsyncMock(return_value=(MANIFEST, None, None)),
    ):
        returned = [
            resolve_release_notes(on_state, update_states, _state(device_id=device_id))
            for device_id in (1, 2)
        ]
        await _settle()
    # Each device gets the notes once, either sent again or straight from the cache
    with_notes = [s for s in returned if s.release_summary] + [
        call.args[0] for call in on_state.call_args_list
    ]
    assert sorted(s.device_id for s in with_notes) == [1, 2]


async def test_chip_families_share_one_download() -> None:
    on_state = MagicMock()
    download = AsyncMock(return_value=(MANIFEST, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, {}, _state())
        await _settle()
        assert resolve_release_notes(
            on_state, {}, _state(key=2, chip_family="ESP32")
        ) == _state(key=2, chip_family="ESP32", release_summary="for esp32")
        # A chip the manifest has no build for gets no notes and no new download
        assert resolve_release_notes(
            on_state, {}, _state(key=3, chip_family="ESP8266")
        ) == _state(key=3, chip_family="ESP8266")
        await _settle()
    download.assert_awaited_once()


@pytest.mark.parametrize(
    ("first_error", "downloads", "sent"),
    [
        # A failed download is not cached, so the next state downloads again
        (OSError("offline"), 2, [_state(release_summary="for s3")]),
        # Without aiohttp there is nothing to retry
        (ImportError(), 1, []),
        # Something that is not a manifest is retried like a failed download
        (([], None, None), 2, [_state(release_summary="for s3")]),
        (({"version": "2.0.0"}, None, None), 2, [_state(release_summary="for s3")]),
    ],
)
async def test_first_download_fails(
    first_error: Any, downloads: int, sent: list[UpdateState]
) -> None:
    on_state = MagicMock()
    download = AsyncMock(side_effect=[first_error, (MANIFEST, None, None)])
    with patch.object(update_manifest, "_download_manifest", download):
        for _ in range(2):
            resolve_release_notes(on_state, {}, _state())
            await _settle()
    assert download.await_count == downloads
    assert [call.args[0] for call in on_state.call_args_list] == sent


async def test_download_manifest() -> None:
    body = json.dumps(MANIFEST).encode()

    async def handler(request: web.Request) -> web.Response:
        if request.path == "/big.json":
            return web.Response(body=b" " * (update_manifest.MAX_MANIFEST_BYTES + 1))
        if request.path == "/missing.json":
            return web.Response(status=404)
        if request.headers.get("If-None-Match") == '"v1"':
            return web.Response(status=304)
        return web.Response(
            body=body,
            content_type="text/plain",
            headers={"ETag": '"v1"', "Last-Modified": "Wed, 09 Dec 2026 10:00:00 GMT"},
        )

    app = web.Application()
    app.router.add_get("/{name}", handler)
    async with TestServer(app) as server:
        url = str(server.make_url("/manifest.json"))
        assert await update_manifest._download_manifest(url, None, None) == (
            MANIFEST,
            '"v1"',
            "Wed, 09 Dec 2026 10:00:00 GMT",
        )
        # Unchanged: 304, no body
        assert await update_manifest._download_manifest(url, '"v1"', "x") is None
        with pytest.raises(ValueError, match="larger than"):
            await update_manifest._download_manifest(
                str(server.make_url("/big.json")), None, None
            )
        with pytest.raises(Exception, match="404"):
            await update_manifest._download_manifest(
                str(server.make_url("/missing.json")), None, None
            )


@pytest.mark.parametrize(
    ("recheck", "notes", "sent"),
    [
        # Unchanged (304): the cached notes stay, nothing is sent again
        (None, "for s3", []),
        # Edited without a version bump: the new notes replace the cached ones
        (
            (
                {
                    "version": "2.0.0",
                    "builds": [{"chipFamily": "ESP32-S3", "ota": {"summary": "fixed"}}],
                },
                '"v2"',
                None,
            ),
            "fixed",
            [_state(release_summary="fixed")],
        ),
        # Notes removed without a version bump: the state is sent again without them
        (({"version": "2.0.0", "builds": []}, None, None), "", [_state()]),
        # The manifest moved on to another release: the notes sent are not taken back
        (({**MANIFEST, "version": "3.0.0"}, None, None), "for s3", []),
        # The recheck fails: the cached notes stay until the next one
        (OSError("offline"), "for s3", []),
    ],
)
async def test_cached_notes_are_rechecked_after_the_interval(
    recheck: Any, notes: str, sent: list[UpdateState]
) -> None:
    on_state = MagicMock()
    update_states: dict[tuple[int, int], UpdateState] = {}
    download = AsyncMock(side_effect=[(MANIFEST, '"v1"', None), recheck])
    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, update_states, _state())
        await _settle()
        on_state.reset_mock()

        # Within the interval the cache answers with no request
        assert resolve_release_notes(on_state, update_states, _state()) == _state(
            release_summary="for s3"
        )
        assert download.await_count == 1

        # After it, the cached notes are returned at once and checked with the ETag
        update_manifest._manifest_cache[
            URL
        ].checked -= update_manifest.REVALIDATE_INTERVAL
        assert resolve_release_notes(on_state, update_states, _state()) == _state(
            release_summary="for s3"
        )
        await _settle()
    download.assert_awaited_with(URL, '"v1"', None)
    assert _cached_summary("ESP32-S3") == notes
    assert [call.args[0] for call in on_state.call_args_list] == sent


async def test_manifest_for_another_release_gives_no_notes() -> None:
    on_state = MagicMock()
    download = AsyncMock(return_value=({**MANIFEST, "version": "3.0.0"}, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, {}, _state())
        await _settle()
        # Until the recheck, the device's next check reports the new release
        assert resolve_release_notes(on_state, {}, _state()) == _state()
    on_state.assert_not_called()
    download.assert_awaited_once()


async def test_one_delivery_per_entity_while_downloading() -> None:
    on_state = MagicMock()
    update_states: dict[tuple[int, int], UpdateState] = {}
    gate, download = _gated_download()
    with patch.object(update_manifest, "_download_manifest", download):
        for _ in range(3):
            resolve_release_notes(on_state, update_states, _state())
        # The same entity on another subscription gets its own delivery
        resolve_release_notes(on_state, {}, _state())
        gate.set()
        await _settle()
    assert on_state.call_count == 2


async def test_state_without_a_manifest_is_not_kept() -> None:
    update_states: dict[tuple[int, int], UpdateState] = {}
    with patch.object(
        update_manifest,
        "_download_manifest",
        AsyncMock(return_value=(MANIFEST, None, None)),
    ):
        resolve_release_notes(MagicMock(), update_states, _state())
        await _settle()
        resolve_release_notes(MagicMock(), update_states, _state(manifest_url=""))
    assert not update_states


async def test_oldest_manifest_is_evicted() -> None:
    download = AsyncMock(return_value=(MANIFEST, None, None))
    with (
        patch.object(update_manifest, "_download_manifest", download),
        patch.object(update_manifest, "_CACHE_SIZE", 1),
    ):
        resolve_release_notes(MagicMock(), {}, _state())
        await _settle()
        other = "https://example.invalid/other.json"
        resolve_release_notes(MagicMock(), {}, _state(manifest_url=other))
        await _settle()
    assert list(update_manifest._manifest_cache) == [other]


async def test_cancelled_download_sends_nothing() -> None:
    on_state = MagicMock()
    _, download = _gated_download()
    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, {}, _state())
        task, _ = update_manifest._in_flight[URL]
        task.cancel()
        await _settle()
    on_state.assert_not_called()


@pytest.mark.parametrize(
    ("installing", "notes"),
    [
        # Installing the release the notes are for keeps them
        (_state(manifest_url="", chip_family="", in_progress=True), "for s3"),
        # A state for another release does not borrow them
        (
            _state(
                manifest_url="",
                chip_family="",
                in_progress=True,
                latest_version="3.0.0",
            ),
            "",
        ),
    ],
)
async def test_notes_kept_while_installing(installing: UpdateState, notes: str) -> None:
    update_states: dict[tuple[int, int], UpdateState] = {}
    with patch.object(
        update_manifest,
        "_download_manifest",
        AsyncMock(return_value=(MANIFEST, None, None)),
    ):
        resolve_release_notes(MagicMock(), update_states, _state())
        await _settle()
        state = resolve_release_notes(MagicMock(), update_states, installing)
    assert state.release_summary == notes


CHECK_MANIFEST = {
    "name": "Device",
    "version": "2.0.0",
    "builds": [
        {
            "chipFamily": "ESP32",
            "ota": {"path": "https://example.invalid/a.bin", "md5": "aa"},
        },
        {
            "chipFamily": "ESP32-S3",
            "ota": {
                "path": "b.bin",
                "md5": "bb",
                "release_url": "https://example.invalid/notes",
                "summary": "for s3",
            },
        },
        # The device installs the first build of its chip family
        {"chipFamily": "ESP32-S3", "ota": {"path": "c.bin", "md5": "cc"}},
    ],
}


def _check(**kwargs: Any) -> UpdateCheckRequest:
    values: dict[str, Any] = {
        "key": 5,
        "manifest_url": URL,
        "chip_family": "ESP32-S3",
        "device_id": 7,
    }
    values.update(kwargs)
    return UpdateCheckRequest(**values)


async def test_update_check_answered_from_the_manifest() -> None:
    download = AsyncMock(return_value=(CHECK_MANIFEST, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        reply = await answer_update_check(_check())
    assert reply == UpdateCheckResultRequest(
        key=5,
        device_id=7,
        latest_version="2.0.0",
        title="Device",
        firmware_url="b.bin",  # relative, as written; the device resolves it
        md5="bb",
        release_url="https://example.invalid/notes",
        release_summary="for s3",
    )


@pytest.mark.parametrize(
    ("request_", "manifest"),
    [
        (_check(chip_family="ESP8266"), CHECK_MANIFEST),
        (_check(manifest_url="file:///etc/passwd"), CHECK_MANIFEST),
        # Fields the device requires
        (_check(), {k: v for k, v in CHECK_MANIFEST.items() if k != "name"}),
        (
            _check(),
            {**CHECK_MANIFEST, "builds": [{"chipFamily": "ESP32-S3", "ota": {}}]},
        ),
        (_check(), {"version": "2.0.0"}),
        (_check(), []),
        (_check(), OSError("offline")),
        (_check(), json.JSONDecodeError("bad", "", 0)),
        (_check(), ImportError()),
    ],
)
async def test_update_check_without_an_answer(
    request_: UpdateCheckRequest, manifest: Any
) -> None:
    if isinstance(manifest, Exception):
        download = AsyncMock(side_effect=manifest)
    else:
        download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        reply = await answer_update_check(request_)
    assert reply == UpdateCheckResultRequest(key=5, device_id=7)


async def test_update_checks_share_one_download() -> None:
    gate, download = _gated_download(CHECK_MANIFEST)
    with patch.object(update_manifest, "_download_manifest", download):
        tasks = [
            asyncio.create_task(answer_update_check(_check(key=key, chip_family=chip)))
            for key, chip in ((1, "ESP32-S3"), (2, "ESP32"))
        ]
        await asyncio.sleep(0)
        gate.set()
        first, second = await asyncio.gather(*tasks)
        # Later checks of the URL come from the cache, as do the release notes
        third = await answer_update_check(_check(key=3))
        state = resolve_release_notes(MagicMock(), {}, _state())
    download.assert_awaited_once()
    assert (first.firmware_url, second.firmware_url) == (
        "b.bin",
        "https://example.invalid/a.bin",
    )
    assert third.latest_version == "2.0.0"
    assert state.release_summary == "for s3"


async def test_update_check_rechecks_after_the_interval() -> None:
    newer = {**CHECK_MANIFEST, "version": "3.0.0"}
    download = AsyncMock(
        side_effect=[(CHECK_MANIFEST, '"v1"', None), (newer, None, None)]
    )
    with patch.object(update_manifest, "_download_manifest", download):
        assert (await answer_update_check(_check())).latest_version == "2.0.0"
        update_manifest._manifest_cache[
            URL
        ].checked -= update_manifest.REVALIDATE_INTERVAL
        assert (await answer_update_check(_check())).latest_version == "3.0.0"
    download.assert_awaited_with(URL, '"v1"', None)


async def test_cancelled_update_check_keeps_the_shared_download() -> None:
    gate, download = _gated_download(CHECK_MANIFEST)
    with patch.object(update_manifest, "_download_manifest", download):
        cancelled = asyncio.create_task(answer_update_check(_check(key=1)))
        waiting = asyncio.create_task(answer_update_check(_check(key=2)))
        await asyncio.sleep(0)
        cancelled.cancel()
        gate.set()
        reply = await waiting
    assert reply.latest_version == "2.0.0"


async def test_release_notes_and_update_check_share_one_download() -> None:
    on_state = MagicMock()
    gate, download = _gated_download(CHECK_MANIFEST)
    with patch.object(update_manifest, "_download_manifest", download):
        resolve_release_notes(on_state, {}, _state())
        check = asyncio.create_task(answer_update_check(_check()))
        await asyncio.sleep(0)
        gate.set()
        reply = await check
        await _settle()
    download.assert_awaited_once()
    assert reply.latest_version == "2.0.0"
    on_state.assert_called_once_with(_state(release_summary="for s3"))
