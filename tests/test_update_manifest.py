"""Update checks answered from the device's update manifest."""

from __future__ import annotations

import asyncio
import gzip
import json
import sys
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from aioesphomeapi import update_manifest
from aioesphomeapi.api_pb2 import UpdateCheckRequest, UpdateCheckResultRequest  # type: ignore[attr-defined]
from aioesphomeapi.update_manifest import answer_update_check

if TYPE_CHECKING:
    from collections.abc import Callable

URL = "https://example.invalid/manifest.json"
MANIFEST = {
    "name": "Device",
    "version": "2.0.0",
    "builds": [
        {
            "chipFamily": "ESP32",
            "ota": {"path": "https://example.invalid/a.bin", "md5": "aa"},
        },
        # Skipped, as the device skips it
        {"ota": {"path": "x.bin", "md5": "xx"}},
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
NO_ANSWER = (None, "")


def _check(**kwargs: Any) -> UpdateCheckRequest:
    values: dict[str, Any] = {
        "key": 5,
        "manifest_url": URL,
        "chip_family": "ESP32-S3",
        "want_summary": True,
        "device_id": 7,
        "request_id": 9,
    }
    values.update(kwargs)
    return UpdateCheckRequest(**values)


def _answer(**kwargs: Any) -> UpdateCheckResultRequest:
    values: dict[str, Any] = {
        "key": 5,
        "device_id": 7,
        "request_id": 9,  # echoed: the device takes only the answer to its latest request
        "latest_version": "2.0.0",
        "title": "Device",
        "release_url": "https://example.invalid/notes",
        "release_summary": "for s3",
        "firmware_path": "b.bin",
    }
    values.update(kwargs)
    return UpdateCheckResultRequest(**values)


def _gated_download(manifest: Any = MANIFEST) -> tuple[asyncio.Event, AsyncMock]:
    """Return a download of manifest that waits for the gate to be set."""
    gate = asyncio.Event()

    async def download(url: str, *_: str | None) -> Any:
        await gate.wait()
        return manifest, None, None

    return gate, AsyncMock(side_effect=download)


@pytest.mark.parametrize(
    ("want_summary", "reply"),
    [(True, _answer()), (False, _answer(release_summary=""))],
)
async def test_answered_from_the_manifest(
    want_summary: bool, reply: UpdateCheckResultRequest
) -> None:
    download = AsyncMock(return_value=(MANIFEST, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        # The notes are returned for the client's own use either way
        assert await answer_update_check(_check(want_summary=want_summary)) == (
            reply,
            "for s3",
        )


@pytest.mark.parametrize(
    ("request_", "manifest"),
    [
        (_check(chip_family="ESP8266"), MANIFEST),
        (_check(manifest_url="file:///etc/passwd"), MANIFEST),
        # Fields the device requires
        (_check(), {k: v for k, v in MANIFEST.items() if k != "name"}),
        (_check(), {k: v for k, v in MANIFEST.items() if k != "version"}),
        (_check(), {**MANIFEST, "builds": [{"chipFamily": "ESP32-S3", "ota": {}}]}),
        (
            _check(),
            {
                **MANIFEST,
                "builds": [{"chipFamily": "ESP32-S3", "ota": {"path": "b.bin"}}],
            },
        ),
        (_check(), {"version": "2.0.0"}),
        (_check(), []),
        (_check(), OSError("offline")),
        (_check(), json.JSONDecodeError("bad", "", 0)),
        (_check(), aiohttp.ClientConnectionError()),
        (_check(), TimeoutError()),
        (
            _check(),
            aiohttp.ClientResponseError(MagicMock(), (), status=404),
        ),
    ],
)
async def test_no_answer(request_: UpdateCheckRequest, manifest: Any) -> None:
    if isinstance(manifest, Exception):
        download = AsyncMock(side_effect=manifest)
    else:
        download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        assert await answer_update_check(request_) == NO_ANSWER


def _levels(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.levelname for r in caplog.records if r.name == update_manifest.__name__]


async def test_unusable_manifest_logged_once_per_chip_family(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    download = AsyncMock(side_effect=[(MANIFEST, '"v1"', None), None, None])
    with patch.object(update_manifest, "_download_manifest", download):
        for _ in range(2):
            await answer_update_check(_check(chip_family="ESP8266"))
        await answer_update_check(_check(chip_family="RP2040"))
    assert _levels(caplog) == ["WARNING", "DEBUG", "WARNING"]
    assert caplog.text.count("no build for") == 3


async def test_invalid_manifest_logged_once_while_it_stays(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    download = AsyncMock(
        side_effect=[
            ({"builds": "x"}, '"v1"', None),
            None,
            (MANIFEST, None, None),
            ([], None, None),
        ]
    )
    with patch.object(update_manifest, "_download_manifest", download):
        for _ in range(4):
            await answer_update_check(_check())
    # Kept for its validators, so the unchanged one is not downloaded again; a warning again
    # after an answer
    assert _levels(caplog) == ["WARNING", "DEBUG", "WARNING"]
    assert caplog.text.count("is not a valid manifest") == 3


async def test_ota_field_that_is_not_text(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    manifest = {
        **MANIFEST,
        "builds": [
            {
                "chipFamily": "ESP32-S3",
                "ota": {"path": "b.bin", "md5": "bb", "summary": 5},
            }
        ],
    }
    # Validator-less downloads, each parsed again: bad, bad, fixed, bad again
    download = AsyncMock(
        side_effect=[
            (manifest, None, None),
            (manifest, None, None),
            (MANIFEST, None, None),
            (manifest, None, None),
        ]
    )
    with patch.object(update_manifest, "_download_manifest", download):
        reply, summary = await answer_update_check(_check())
        for _ in range(3):
            await answer_update_check(_check())
    assert reply is not None
    assert summary == ""
    # A warning once per URL, debug until the field is valid again
    assert _levels(caplog) == ["WARNING", "DEBUG", "WARNING"]
    assert "has ota fields that are not text: summary" in caplog.text


async def test_every_check_revalidates() -> None:
    download = AsyncMock(
        side_effect=[
            (MANIFEST, '"v1"', "Wed, 09 Dec 2026 10:00:00 GMT"),
            None,  # unchanged
            ({**MANIFEST, "version": "3.0.0"}, '"v2"', None),
        ]
    )
    with patch.object(update_manifest, "_download_manifest", download):
        assert (await answer_update_check(_check()))[0] == _answer()
        assert (await answer_update_check(_check()))[0] == _answer()
        download.assert_awaited_with(URL, '"v1"', "Wed, 09 Dec 2026 10:00:00 GMT")
        reply, _ = await answer_update_check(_check())
    assert reply.latest_version == "3.0.0"
    assert download.await_count == 3


async def test_failed_recheck_is_no_answer() -> None:
    download = AsyncMock(side_effect=[(MANIFEST, '"v1"', None), OSError("offline")])
    with patch.object(update_manifest, "_download_manifest", download):
        await answer_update_check(_check())
        # Not the cached manifest: the device could not tell it from a real check
        assert await answer_update_check(_check()) == NO_ANSWER


async def test_checks_of_one_url_share_one_download() -> None:
    gate, download = _gated_download()
    with patch.object(update_manifest, "_download_manifest", download):
        tasks = [
            asyncio.create_task(answer_update_check(_check(chip_family=chip)))
            for chip in ("ESP32-S3", "ESP32")
        ]
        await asyncio.sleep(0)
        gate.set()
        (first, _), (second, _) = await asyncio.gather(*tasks)
    download.assert_awaited_once()
    # Each from its own chip family's build
    assert (first.release_url, second.release_url) == (
        "https://example.invalid/notes",
        "",
    )


async def test_cancelled_check_keeps_the_shared_download() -> None:
    gate, download = _gated_download()
    with patch.object(update_manifest, "_download_manifest", download):
        cancelled = asyncio.create_task(answer_update_check(_check(key=1)))
        waiting = asyncio.create_task(answer_update_check(_check(key=2)))
        await asyncio.sleep(0)
        cancelled.cancel()
        gate.set()
        reply, _ = await waiting
    assert reply.latest_version == "2.0.0"


@pytest.mark.parametrize(
    ("summary", "want_summary", "answer"),
    [
        # Notes the device wants but cannot take: no answer, so it downloads them itself
        ("x" * update_manifest.MAX_REPLY_BYTES, True, NO_ANSWER),
        # Notes the device does not want are not sent, however long
        (
            "x" * update_manifest.MAX_REPLY_BYTES,
            False,
            (_answer(release_summary=""), "x" * update_manifest.MAX_REPLY_BYTES),
        ),
        ("short", True, (_answer(release_summary="short"), "short")),
    ],
    ids=["too-long-wanted", "too-long-not-wanted", "short"],
)
async def test_notes_too_long_for_the_device(
    summary: str, want_summary: bool, answer: Any
) -> None:
    manifest = {
        **MANIFEST,
        "builds": [
            {
                "chipFamily": "ESP32-S3",
                "ota": {
                    "path": "b.bin",
                    "md5": "bb",
                    "release_url": "https://example.invalid/notes",
                    "summary": summary,
                },
            }
        ],
    }
    download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        assert await answer_update_check(_check(want_summary=want_summary)) == answer


@pytest.mark.parametrize(
    "manifest",
    [
        {**MANIFEST, "name": "x" * update_manifest.MAX_REPLY_BYTES},
        # The path is a field the device needs, not notes that could be left out
        {
            **MANIFEST,
            "builds": [
                {
                    "chipFamily": "ESP32-S3",
                    "ota": {
                        "path": "x" * update_manifest.MAX_REPLY_BYTES,
                        "md5": "bb",
                    },
                }
            ],
        },
    ],
)
async def test_answer_too_long_for_the_device(manifest: dict[str, Any]) -> None:
    download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        assert await answer_update_check(_check(want_summary=False)) == NO_ANSWER


async def test_oldest_manifest_is_evicted() -> None:
    download = AsyncMock(return_value=(MANIFEST, '"v1"', None))
    other = "https://example.invalid/other.json"
    with (
        patch.object(update_manifest, "_download_manifest", download),
        patch.object(update_manifest, "_CACHE_SIZE", 1),
    ):
        await answer_update_check(_check())
        await answer_update_check(_check(manifest_url=other))
    assert list(update_manifest._manifest_cache) == [other]


async def test_download_manifest() -> None:
    body = json.dumps(MANIFEST).encode()

    encodings: list[str | None] = []

    # Fixed answers by path; /manifest.json is the manifest, or a 304 for its ETag
    fixed: dict[str, Callable[[], web.Response]] = {
        "/redirect.json": lambda: web.Response(
            status=302, headers={"Location": "/manifest.json"}
        ),
        "/redirect-unchanged.json": lambda: web.Response(
            status=302, headers={"Location": "/unchanged.json"}
        ),
        "/unchanged.json": lambda: web.Response(status=304),
        "/no-store.json": lambda: web.Response(
            body=body,
            headers={"ETag": '"v1"', "Cache-Control": "private, no-store"},
        ),
        "/accepted.json": lambda: web.Response(status=202, body=body),
        # Sent compressed even though identity was asked for
        "/gzip.json": lambda: web.Response(
            body=gzip.compress(body), headers={"Content-Encoding": "gzip"}
        ),
        "/big.json": lambda: web.Response(
            body=b" " * (update_manifest.MAX_MANIFEST_BYTES + 1)
        ),
        "/missing.json": lambda: web.Response(status=404),
    }

    async def handler(request: web.Request) -> web.Response:
        encodings.append(request.headers.get("Accept-Encoding"))
        if (answer := fixed.get(request.path)) is not None:
            return answer()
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
        # Not decompressed: a small compressed body could expand past the size cap
        with pytest.raises(ValueError, match="compressed"):
            await update_manifest._download_manifest(
                str(server.make_url("/gzip.json")), None, None
            )
        # A redirected manifest keeps no validators: next time it may lead elsewhere
        assert await update_manifest._download_manifest(
            str(server.make_url("/redirect.json")), None, None
        ) == (MANIFEST, None, None)
        # A 304 after a redirect does not validate the URL's own cached copy: asked again
        assert await update_manifest._download_manifest(
            str(server.make_url("/redirect.json")), '"v1"', None
        ) == (MANIFEST, None, None)
        with pytest.raises(ValueError, match="not modified"):
            await update_manifest._download_manifest(
                str(server.make_url("/redirect-unchanged.json")), None, None
            )
        # The server says not to store it: no validators to keep
        assert await update_manifest._download_manifest(
            str(server.make_url("/no-store.json")), None, None
        ) == (MANIFEST, None, None)
        # A 304 to a request that asked nothing cannot validate a cached copy
        with pytest.raises(ValueError, match="not modified"):
            await update_manifest._download_manifest(
                str(server.make_url("/unchanged.json")), None, None
            )
        # As the device, only a 200 carries a manifest
        with pytest.raises(ValueError, match="HTTP 202"):
            await update_manifest._download_manifest(
                str(server.make_url("/accepted.json")), None, None
            )
    assert set(encodings) == {"identity"}


async def test_unexpected_error_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    download = AsyncMock(
        side_effect=[RuntimeError("bug"), RuntimeError("bug"), KeyError("other")]
    )
    with patch.object(update_manifest, "_download_manifest", download):
        # Logged by the shared download itself, which may have no check left waiting
        for _ in range(3):
            assert await answer_update_check(_check()) == NO_ANSWER
    records = [r for r in caplog.records if r.name == update_manifest.__name__]
    # A traceback the first time, then debug with the error while it repeats; another
    # kind of error is a warning with its traceback again
    assert [(r.levelname, bool(r.exc_info)) for r in records] == [
        ("WARNING", True),
        ("DEBUG", False),
        ("WARNING", True),
    ]
    assert "Unexpected error downloading update manifest" in records[0].getMessage()
    assert "RuntimeError: bug" in records[1].getMessage()
    assert "KeyError" in records[2].getMessage()


async def test_one_kind_of_failure_does_not_hide_another(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    download = AsyncMock(side_effect=aiohttp.ClientConnectionError())
    with patch.object(update_manifest, "_download_manifest", download):
        with patch.object(update_manifest, "MAX_DOWNLOADS", 0):
            await answer_update_check(_check())
        # The download cap refused it; the first real failure still warns
        await answer_update_check(_check())
        await answer_update_check(_check())
    assert _levels(caplog) == ["WARNING", "WARNING", "DEBUG"]


@pytest.mark.parametrize(
    ("error", "text"),
    [
        (aiohttp.ClientResponseError(MagicMock(), (), status=404), "HTTP 404"),
        (json.JSONDecodeError("bad", "", 0), "bad"),
        (aiohttp.ClientConnectionError(), "ClientConnectionError"),
        # The cause is kept, as it holds no credentials or query
        (
            aiohttp.ClientConnectionError("Cannot connect to host example.invalid:443"),
            "ClientConnectionError: Cannot connect to host example.invalid:443",
        ),
        # Both a ClientError and a ValueError, with the full URL in its message
        (
            aiohttp.InvalidURL("https://user:secret@example.invalid/x?token=abc"),
            "InvalidURL",
        ),
        # A redirect to a URL that is not http, which its message holds in full
        (
            aiohttp.NonHttpUrlRedirectClientError(
                "ftp://user:secret@example.invalid/x?token=abc"
            ),
            "NonHttpUrlRedirectClientError",
        ),
    ],
)
async def test_download_errors_logged(
    caplog: pytest.LogCaptureFixture, error: Exception, text: str
) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    url = "https://user:secret@example.invalid/manifest.json?token=abc"
    # Fails twice, works, then fails again
    download = AsyncMock(side_effect=[error, error, (MANIFEST, None, None), error])
    with patch.object(update_manifest, "_download_manifest", download):
        for _ in range(4):
            await answer_update_check(_check(manifest_url=url))
    records = [r for r in caplog.records if r.name == update_manifest.__name__]
    # A lasting failure is a warning once; it is again after a success
    assert [r.levelname for r in records] == ["WARNING", "DEBUG", "WARNING"]
    record = records[0]
    assert text in record.getMessage()
    assert "https://example.invalid/manifest.json" in record.getMessage()
    assert "secret" not in caplog.text
    assert "token" not in caplog.text


@pytest.mark.parametrize(
    ("url", "logged"),
    [
        ("https://u:p@host:8443/a/m.json?t=1#f", "https://host:8443/a/m.json"),
        ("http://host/m\x1b[31m.json", "http://host/m[31m.json"),
        ("https://host:99999/m.json", "<invalid URL>"),
    ],
)
def test_url_for_log(url: str, logged: str) -> None:
    assert update_manifest.url_for_log(url) == logged


async def test_unchanged_after_eviction_keeps_the_answer() -> None:
    other = "https://example.invalid/other.json"
    gate = asyncio.Event()

    async def download(url: str, *_: str | None) -> Any:
        if url == URL and update_manifest._manifest_cache.get(URL) is not None:
            await gate.wait()
            return None  # unchanged
        return MANIFEST, '"v1"', None

    with (
        patch.object(update_manifest, "_download_manifest", download),
        patch.object(update_manifest, "_CACHE_SIZE", 1),
    ):
        await answer_update_check(_check())
        recheck = asyncio.create_task(answer_update_check(_check()))
        await asyncio.sleep(0)
        # Evicts URL while its recheck waits for the 304
        await answer_update_check(_check(manifest_url=other))
        gate.set()
        reply, _ = await recheck
    assert reply is not None
    assert reply.latest_version == "2.0.0"


def test_aiohttp_available_needs_an_import(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    update_manifest.aiohttp_available.cache_clear()
    try:
        with patch.dict(sys.modules, {"aiohttp": None}):
            assert not update_manifest.aiohttp_available()
    finally:
        update_manifest.aiohttp_available.cache_clear()
    assert update_manifest.aiohttp_available()
    update_manifest.aiohttp_available.cache_clear()
    # Not installed is normal: debug only
    assert _levels(caplog) == ["DEBUG"]


def test_broken_aiohttp_install_is_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    real_import = __import__

    def broken_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "aiohttp":
            msg = "cannot import name 'x' from partially initialized module"
            raise ImportError(msg)
        return real_import(name, *args, **kwargs)

    update_manifest.aiohttp_available.cache_clear()
    try:
        with patch("builtins.__import__", broken_import):
            assert not update_manifest.aiohttp_available()
    finally:
        update_manifest.aiohttp_available.cache_clear()
    assert _levels(caplog) == ["WARNING"]


async def test_manifest_without_validators_is_not_kept() -> None:
    download = AsyncMock(side_effect=[(MANIFEST, '"v1"', None), (MANIFEST, None, None)])
    with patch.object(update_manifest, "_download_manifest", download):
        await answer_update_check(_check())
        assert URL in update_manifest._manifest_cache
        # Nothing to revalidate it with: not kept, and the older copy goes too
        reply, _ = await answer_update_check(_check())
    assert reply == _answer()
    assert URL not in update_manifest._manifest_cache


async def test_checks_on_two_event_loops_do_not_share_a_download() -> None:
    main_loop = asyncio.get_running_loop()
    gate = asyncio.Event()

    async def download(url: str, *_: str | None) -> Any:
        if asyncio.get_running_loop() is main_loop:
            await gate.wait()
        return MANIFEST, None, None

    with patch.object(update_manifest, "_download_manifest", download):
        first = asyncio.create_task(answer_update_check(_check()))
        await asyncio.sleep(0)
        # A check of the same URL on another thread's loop, while the first is in flight
        other, _ = await asyncio.to_thread(asyncio.run, answer_update_check(_check()))
        gate.set()
        reply, _ = await first
    assert other == reply == _answer()


def _answered(
    checks: update_manifest.UpdateChecks, key: int, summary: str, request_id: int = 1
) -> None:
    checks.asked(key, 0, request_id)
    checks.remember(key, 0, request_id, "2.0.0", summary)


def test_answers_kept_are_capped() -> None:
    checks = update_manifest.UpdateChecks()
    for key in range(update_manifest.MAX_ANSWERS + 1):
        _answered(checks, key, f"notes {key}")
    # The oldest is dropped
    assert checks.summary(0, 0, "2.0.0") == ""
    assert checks.summary(1, 0, "2.0.0") == "notes 1"
    assert checks.summary(1, 0, "3.0.0") == ""
    # Remembering again makes it the newest
    _answered(checks, 1, "again")
    _answered(checks, 1000, "")
    assert checks.summary(1, 0, "2.0.0") == "again"
    checks.forget(1, 0, 1)
    checks.forget(1, 0, 1)
    assert checks.summary(1, 0, "2.0.0") == ""


@pytest.mark.parametrize("older_fails", [False, True])
def test_only_the_newest_check_changes_the_answer(older_fails: bool) -> None:
    checks = update_manifest.UpdateChecks()
    checks.asked(1, 0, 1)
    checks.asked(1, 0, 2)  # asked again, as after a new source URL
    checks.remember(1, 0, 2, "2.0.0", "newest")
    # The older check finishes last; the device ignores its answer, and so is it here
    if older_fails:
        checks.forget(1, 0, 1)
    else:
        checks.remember(1, 0, 1, "2.0.0", "older")
    assert checks.summary(1, 0, "2.0.0") == "newest"


async def test_failing_urls_kept_are_capped(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    with patch.object(update_manifest, "_CACHE_SIZE", 1):
        for url in ("ftp://a/m.json", "ftp://b/m.json", "ftp://a/m.json"):
            await answer_update_check(_check(manifest_url=url))
    # The first URL was dropped by the second, so its next failure is a warning again
    assert _levels(caplog) == ["WARNING", "WARNING", "WARNING"]


@pytest.mark.parametrize(
    ("field", "answered"),
    [
        # A lone surrogate cannot be sent in a protobuf string
        ("summary", True),
        ("name", False),
        ("version", False),
    ],
)
async def test_text_that_cannot_be_sent(field: str, answered: bool) -> None:
    manifest: dict[str, Any] = {
        **MANIFEST,
        "builds": [
            {
                "chipFamily": "ESP32-S3",
                "ota": {"path": "b.bin", "md5": "bb", "summary": "\ud800"},
            }
        ],
    }
    if field != "summary":
        manifest[field] = "\ud800"
    download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        reply, summary = await answer_update_check(_check())
    assert (reply is not None) is answered
    assert summary == ""


def test_answer_dropped_with_its_request() -> None:
    checks = update_manifest.UpdateChecks()
    _answered(checks, 0, "notes")
    # Checks asked for other entities push its request out; its answer goes with it
    for key in range(1, update_manifest.MAX_ANSWERS + 1):
        checks.asked(key, 0, 1)
    assert checks.summary(0, 0, "2.0.0") == ""


@pytest.mark.parametrize(
    ("manifest", "want_summary", "text"),
    [
        (
            {
                **MANIFEST,
                "builds": [
                    {
                        "chipFamily": "ESP32-S3",
                        "ota": {
                            "path": "b.bin",
                            "md5": "bb",
                            "summary": "x" * update_manifest.MAX_REPLY_BYTES,
                        },
                    }
                ],
            },
            True,
            "Release notes in",
        ),
        (
            {**MANIFEST, "name": "x" * update_manifest.MAX_REPLY_BYTES},
            False,
            "has fields too long",
        ),
        # Too large even without the notes: the fields are named, not the notes
        (
            {**MANIFEST, "name": "x" * update_manifest.MAX_REPLY_BYTES},
            True,
            "has fields too long",
        ),
    ],
    ids=["notes", "fields", "fields-with-notes-wanted"],
)
async def test_too_large_for_the_device_warns_once(
    caplog: pytest.LogCaptureFixture, manifest: Any, want_summary: bool, text: str
) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    download = AsyncMock(side_effect=[(manifest, '"v1"', None), None])
    with patch.object(update_manifest, "_download_manifest", download):
        for _ in range(2):
            assert (
                await answer_update_check(_check(want_summary=want_summary))
                == NO_ANSWER
            )
    # A warning once per download of the manifest, then debug
    assert _levels(caplog) == ["WARNING", "DEBUG"]
    assert caplog.text.count(text) == 2


async def test_not_modified_but_no_longer_to_be_stored() -> None:
    body = json.dumps(MANIFEST).encode()
    no_store = False

    async def handler(request: web.Request) -> web.Response:
        headers = {"Cache-Control": "no-store"} if no_store else {"ETag": '"v1"'}
        if request.headers.get("If-None-Match") == '"v1"':
            return web.Response(status=304, headers=headers)
        return web.Response(body=body, headers=headers)

    app = web.Application()
    app.router.add_get("/manifest.json", handler)
    async with TestServer(app) as server:
        url = str(server.make_url("/manifest.json"))
        assert (await answer_update_check(_check(manifest_url=url)))[0] is not None
        assert url in update_manifest._manifest_cache
        # The server now says not to store it: asked again in full, and the copy dropped
        no_store = True
        reply, _ = await answer_update_check(_check(manifest_url=url))
    assert reply is not None
    assert reply.latest_version == "2.0.0"
    assert url not in update_manifest._manifest_cache


VERSIONS = {
    "versions": [
        {
            "version": "3.0.9",
            "url": "https://example.invalid/9.bin",
            "sha256": "99" * 32,
        },
        {
            "version": "3.1.0",
            "url": "https://example.invalid/10.bin",
            "sha256": "10" * 32,
        },
        {
            "version": "3.0.10",
            "url": "https://example.invalid/010.bin",
            "sha256": "01" * 32,
        },
        # Skipped, as the device skips them
        {"version": "3.0.11", "url": "https://example.invalid/11.bin"},
        {"version": "next", "url": "https://example.invalid/n.bin", "sha256": "00"},
        {"version": f"{'9' * 5000}.0", "url": "x", "sha256": "00"},
        {"version": "3.0.0000000099", "url": "x", "sha256": "00"},
        {"version": "3.0000000001", "url": "x", "sha256": "00"},
        {"version": "3.0.+1", "url": "x", "sha256": "00"},
        {"version": "3.0. 1", "url": "x", "sha256": "00"},
        "3.0.12",
    ]
}


@pytest.mark.parametrize("version", ["3.1", "3.1.", "3.1.rc1", "3.1rc1"])
async def test_version_without_a_patch_number(version: str) -> None:
    """The device reads the missing number as 0."""
    entry = {"url": "x", "sha256": "1" * 64}
    manifest = {
        "versions": [{"version": version, **entry}, {"version": "3.0.9", **entry}]
    }
    download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        reply, _ = await answer_update_check(_check(max_version="3.1.0"))
    assert reply.latest_version == version


async def test_ignored_versions_are_logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("DEBUG", logger=update_manifest.__name__)
    download = AsyncMock(return_value=(VERSIONS, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        await answer_update_check(_check(max_version="3.1.0"))
    assert "ignored 8 of 11 versions" in caplog.text


@pytest.mark.parametrize(
    ("max_version", "version"),
    [
        ("3.1.0", "3.1.0"),
        ("4.0", "3.1.0"),
        ("3.0.99", "3.0.10"),
        ("3.0.9", "3.0.9"),
        ("3.0.9-rc1", "3.0.9"),
    ],
)
@pytest.mark.parametrize("manifest", [VERSIONS, MANIFEST | VERSIONS])
async def test_newest_usable_version(
    max_version: str, version: str, manifest: dict[str, Any]
) -> None:
    download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        assert await answer_update_check(_check(max_version=max_version)) == (
            _answer(
                latest_version=version,
                title="",
                release_url="",
                release_summary="",
                firmware_path="",
            ),
            "",
        )


@pytest.mark.parametrize(
    ("max_version", "manifest"),
    [
        ("3.0.8", VERSIONS),
        (
            "3.0.0",
            {"versions": [{"version": "3.0.+1", "url": "x", "sha256": "1" * 64}]},
        ),
        ("unknown", VERSIONS),
        ("3.1.0", MANIFEST),
        ("3.1.0", {"versions": {}}),
        ("3.1.0", []),
        # Not sent by a device that reads builds
        ("", VERSIONS),
        (
            "3.1.0",
            {
                "versions": [
                    {"version": f"3.1.0-{'x' * 9000}", "url": "x", "sha256": "1" * 64}
                ]
            },
        ),
    ],
)
async def test_no_usable_version(max_version: str, manifest: Any) -> None:
    download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        assert await answer_update_check(_check(max_version=max_version)) == NO_ANSWER


@pytest.mark.parametrize(
    "entry",
    [
        {"url": "", "sha256": "1" * 64},
        {"url": "x", "sha256": ""},
        {"url": "x", "sha256": "1" * 63},
        {"url": "x", "sha256": "g" * 64},
    ],
)
async def test_newest_version_not_installable(entry: dict[str, str]) -> None:
    """The device picks this entry and refuses it, so an older one is not offered."""
    manifest = {"versions": [{"version": "3.1.0", **entry}, VERSIONS["versions"][0]]}
    download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        assert await answer_update_check(_check(max_version="3.1.0")) == NO_ANSWER


async def test_first_of_equal_versions() -> None:
    """The suffix is not compared, and the device keeps the first of equal versions."""
    entry = {"url": "x", "sha256": "1" * 64}
    manifest = {
        "versions": [{"version": v, **entry} for v in ("3.1.0-b", "3.1.0-a", "3.1.0")]
    }
    download = AsyncMock(return_value=(manifest, None, None))
    with patch.object(update_manifest, "_download_manifest", download):
        reply, _ = await answer_update_check(_check(max_version="3.1.0"))
    assert reply is not None
    assert reply.latest_version == "3.1.0-b"
