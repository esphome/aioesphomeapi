"""Update checks the client answers for the device from its update manifest (API 1.21)."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass, field
from functools import cache, partial
import json
import logging
import re
import threading
from typing import TYPE_CHECKING, Any, NamedTuple, TypeGuard
from urllib.parse import urlsplit, urlunsplit

from ._sanitize import safe_label_str
from .api_pb2 import UpdateCheckResultRequest  # type: ignore[attr-defined]
from .util import create_eager_task

if TYPE_CHECKING:
    from aiohttp import ClientResponse

    from .api_pb2 import UpdateCheckRequest  # type: ignore[attr-defined]

_LOGGER = logging.getLogger(__name__)

FETCH_TIMEOUT = 30.0
MAX_MANIFEST_BYTES = 256 * 1024
# The device closes the connection on a larger message (8 KiB on an ESP8266)
MAX_REPLY_BYTES = 8000
_CACHE_SIZE = 32
_MAX_LOG_LEN = 200
# Per connection, beyond which a check gets an empty answer: manifest URLs being checked at once,
# and checks at once (checks of one URL share its download), then the answers kept for notes
MAX_PENDING_URLS = 4
MAX_PENDING_CHECKS = 32
# Downloads running at once in the process, counted until each really ends, so connections
# that come and go cannot pile them up
MAX_DOWNLOADS = 32
MAX_ANSWERS = 64
_MAX_WARNED = 16
# major.minor[.patch], anything after it ignored, as the device reads a version
# A number with more than 9 digits is no match, as int() refuses very long numbers, and neither is a patch with a
# space or sign, which the device would read
_VERSION = re.compile(
    r"(\d{1,9})\.(\d{1,9})(?!\d)(?:\.(\d{1,9})(?!\d)|(?!\.[\d\s+-]))", re.ASCII
)
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


class _Build(NamedTuple):
    path: str
    md5: str
    release_url: str
    summary: str


class _Version(NamedTuple):
    order: tuple[int, int, int]
    version: str
    installable: bool


@dataclass(slots=True)
class _CachedManifest:
    version: str  # "" for a manifest that is not valid
    name: str | None
    builds: dict[str, _Build]  # chipFamily -> the build the device installs
    etag: str | None
    last_modified: str | None
    versions: list[_Version]  # usable entries of a manifest that lists versions
    warned: set[str] = field(default_factory=set)  # chip families already logged
    size_warned: bool = False  # a reply too large for the device already logged

    def log_too_large(self, msg: str, url: str) -> None:
        """Log a reply too large for the device: a warning once per download, then debug."""
        _LOGGER.log(
            logging.DEBUG if self.size_warned else logging.WARNING,
            msg,
            url_for_log(url),
        )
        self.size_warned = True


# The last download of each manifest URL, revalidated with a conditional GET on every check
_manifest_cache: OrderedDict[str, _CachedManifest] = OrderedDict()
_cache_lock = threading.Lock()
_in_flight_lock = threading.Lock()
# (URL, kind of failure) of the failed checks, oldest first: a lasting failure is a warning
# once, then debug; each kind warns on its own, so one cannot hide another
_failing: OrderedDict[tuple[str, str], None] = OrderedDict()
# URLs whose manifest has an ota field that is not text, logged the same way
_bad_fields: OrderedDict[str, None] = OrderedDict()
# Keyed by event loop too: a task can only be awaited on its own loop
_in_flight: dict[
    tuple[asyncio.AbstractEventLoop, str], asyncio.Task[_CachedManifest | None]
] = {}


class UpdateChecks:
    """The update checks of one connection: the ones running, and their answers."""

    __slots__ = ("_answers", "_capped", "_latest", "_pending", "_pending_count")

    def __init__(self) -> None:
        # (key, device_id) -> (latest_version, release_summary)
        self._answers: dict[tuple[int, int], tuple[str, str]] = {}
        # (key, device_id) -> request_id of the newest check asked, oldest first
        self._latest: OrderedDict[tuple[int, int], int] = OrderedDict()
        self._pending: dict[str, int] = {}  # manifest URL -> checks running
        self._pending_count = 0
        self._capped = False

    def asked(self, key: int, device_id: int, request_id: int) -> None:
        """Note the newest check asked for an entity; only its answer is kept."""
        entity = (key, device_id)
        self._latest[entity] = request_id
        self._latest.move_to_end(entity)
        if len(self._latest) > MAX_ANSWERS:
            # Its answer goes too: no later answer could replace or drop it
            self._answers.pop(self._latest.popitem(last=False)[0], None)

    def start(self, url: str) -> bool:
        """Count a check of url as running, or return False when over a cap."""
        if self._pending_count >= MAX_PENDING_CHECKS or (
            url not in self._pending and len(self._pending) >= MAX_PENDING_URLS
        ):
            return False
        self._pending[url] = self._pending.get(url, 0) + 1
        self._pending_count += 1
        return True

    def first_refusal(self) -> bool:
        """Return True the first time a check over a cap is refused on this connection."""
        first = not self._capped
        self._capped = True
        return first

    def finish(self, url: str) -> None:
        """Count a check of url as done."""
        self._pending_count -= 1
        if (count := self._pending[url] - 1) == 0:
            del self._pending[url]
        else:
            self._pending[url] = count

    @property
    def pending(self) -> int:
        """Return the number of checks running."""
        return self._pending_count

    def remember(
        self, key: int, device_id: int, request_id: int, version: str, summary: str
    ) -> None:
        """Keep the answer to the entity's newest check.

        Bounded, as only entities with a request kept (at most MAX_ANSWERS) have one.
        """
        entity = (key, device_id)
        # An older check that finished last; the device ignores its answer too
        if self._latest.get(entity) != request_id:
            return
        self._answers[entity] = (version, summary)

    def forget(self, key: int, device_id: int, request_id: int) -> None:
        """Drop the entity's answer, as its newest check was answered empty."""
        entity = (key, device_id)
        if self._latest.get(entity) == request_id:
            self._answers.pop(entity, None)

    def summary(self, key: int, device_id: int, version: str) -> str:
        """Return the release notes answered for the entity's version, or ""."""
        answer = self._answers.get((key, device_id))
        return answer[1] if answer is not None and answer[0] == version else ""


@cache
def aiohttp_available() -> bool:
    """Return whether aiohttp, which downloads the manifests, can be imported."""
    try:
        import aiohttp  # noqa: F401, PLC0415
    except ImportError as err:
        # Not installed is normal; installed but broken is worth seeing
        missing = isinstance(err, ModuleNotFoundError) and err.name == "aiohttp"
        _LOGGER.log(
            logging.DEBUG if missing else logging.WARNING,
            "Update checks are off, aiohttp cannot be imported: %s",
            err,
        )
        return False
    return True


def url_for_log(url: str) -> str:
    """Return a device-supplied URL fit for a log line, without credentials or query."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.port is not None:
            host = f"{host}:{parts.port}"
    except ValueError:
        return "<invalid URL>"
    return safe_label_str(
        urlunsplit((parts.scheme, host, parts.path, "", "")), _MAX_LOG_LEN
    )


async def answer_update_check(
    request: UpdateCheckRequest,
) -> tuple[UpdateCheckResultRequest | None, str]:
    """Return the reply to an update check and the release notes of its build.

    The reply is None when the check failed, and has release notes only when the device
    asked for them.
    """
    url = request.manifest_url
    if not url.startswith(("https://", "http://")):
        _log_failure(
            url, "url", "Update manifest URL %s is not http or https", url_for_log(url)
        )
        return None, ""
    if (download := _start_fetch(url)) is None:
        _log_failure(
            url,
            "cap",
            "Too many update manifest downloads at once; %s not checked",
            url_for_log(url),
        )
        return None, ""
    # Shielded: the download is shared with other checks of the same URL
    if (manifest := await asyncio.shield(download)) is None:
        return None, ""
    if request.max_version:
        return _answer_from_versions(request, manifest), ""
    return _answer_from_builds(request, manifest)


def _reply(
    request: UpdateCheckRequest, manifest: _CachedManifest, **fields: str
) -> UpdateCheckResultRequest | None:
    """Return a reply with these fields, or None when it is too large for the device."""
    reply = UpdateCheckResultRequest(
        key=request.key,
        device_id=request.device_id,
        request_id=request.request_id,
        **fields,
    )
    if reply.ByteSize() > MAX_REPLY_BYTES:
        manifest.log_too_large(
            "Update manifest %s has fields too long for the device",
            request.manifest_url,
        )
        return None
    return reply


def _answer_from_builds(
    request: UpdateCheckRequest, manifest: _CachedManifest
) -> tuple[UpdateCheckResultRequest | None, str]:
    """Return the reply for the device's chip and the release notes of that build."""
    url = request.manifest_url
    if not manifest.version:
        _log_failure(
            url,
            "invalid",
            "Update manifest %s is not a valid manifest",
            url_for_log(url),
        )
        return None, ""
    chip_family = request.chip_family
    build = manifest.builds.get(chip_family)
    # Not sent, but the device offers only such a build, which an install fetches again
    if manifest.name is None or build is None or not build.path or not build.md5:
        # A warning once per chip family of this download, bounded as they come from devices
        first = (
            chip_family not in manifest.warned and len(manifest.warned) < _MAX_WARNED
        )
        if first:
            manifest.warned.add(chip_family)
        _LOGGER.log(
            logging.WARNING if first else logging.DEBUG,
            "Update manifest %s has no name, or no build for %s with an ota path and md5",
            url_for_log(url),
            safe_label_str(chip_family, _MAX_LOG_LEN),
        )
        return None, ""
    _clear_failures(url)
    # The fields first, so a reply too large without the notes is not blamed on them
    reply = _reply(
        request,
        manifest,
        latest_version=manifest.version,
        title=manifest.name,
        release_url=build.release_url,
        firmware_path=build.path,
    )
    if reply is None:
        return None, ""
    if request.want_summary:
        reply.release_summary = build.summary
        if reply.ByteSize() > MAX_REPLY_BYTES:
            # Empty, so the device downloads the manifest itself and keeps the notes it wants
            manifest.log_too_large(
                "Release notes in %s are too long to send to the device", url
            )
            return None, ""
    return reply, build.summary


def _answer_from_versions(
    request: UpdateCheckRequest, manifest: _CachedManifest
) -> UpdateCheckResultRequest | None:
    """Return the newest listed version the device can use, or None when there is none."""
    url = request.manifest_url
    max_order = _version_order(request.max_version)
    # The first of equal versions, as the device picks it
    best = max(
        (v for v in manifest.versions if max_order and v.order <= max_order),
        key=lambda v: v.order,
        default=None,
    )
    if best is None:
        _log_failure(
            url,
            "versions",
            "Update manifest %s lists no version up to %s",
            url_for_log(url),
            safe_label_str(request.max_version, _MAX_LOG_LEN),
        )
        return None
    # The device picks the same entry and refuses to install it, so an older one is no answer
    if not best.installable:
        _log_failure(
            url,
            "entry",
            "Update manifest %s has no url or no valid sha256 for version %s",
            url_for_log(url),
            safe_label_str(best.version, _MAX_LOG_LEN),
        )
        return None
    if (reply := _reply(request, manifest, latest_version=best.version)) is not None:
        _clear_failures(url)
    return reply


async def _download_manifest(
    url: str, etag: str | None, last_modified: str | None
) -> tuple[Any, str | None, str | None] | None:
    """Return the manifest with its ETag and Last-Modified, or None when unchanged (304)."""
    import aiohttp  # noqa: PLC0415

    # Not compressed: the size cap must hold for the body as it is parsed
    headers = {"Accept-Encoding": "identity"}
    if etag is not None:
        headers["If-None-Match"] = etag
    if last_modified is not None:
        headers["If-Modified-Since"] = last_modified
    timeout = aiohttp.ClientTimeout(total=FETCH_TIMEOUT)
    async with (
        aiohttp.ClientSession(timeout=timeout, auto_decompress=False) as session,
        session.get(url, headers=headers) as resp,
    ):
        # A redirect may lead elsewhere next time, where the same validators could match
        # another resource, so a redirected manifest is not revalidated, nor is one the
        # server says not to store
        keep = not resp.history and (
            "no-store" not in resp.headers.get("Cache-Control", "").lower()
        )
        if resp.status != 304:
            body = await _read_body(resp)
            if not keep:
                return json.loads(body), None, None
            return (
                json.loads(body),
                resp.headers.get("ETag"),
                resp.headers.get("Last-Modified"),
            )
        if etag is None and last_modified is None:
            # Nothing to validate: reusing a cached copy could be stale
            msg = "not modified answer to a request without validators"
            raise ValueError(msg)
        if keep:
            return None
    # Asked again in full, so the cached copy is replaced, or dropped when not to be kept
    return await _download_manifest(url, None, None)


async def _read_body(resp: ClientResponse) -> bytearray:
    """Return the body of a successful, uncompressed response, up to MAX_MANIFEST_BYTES."""
    resp.raise_for_status()
    # As the device, which takes a manifest only from a 200
    if resp.status != 200:
        msg = f"HTTP {resp.status} is not a manifest"
        raise ValueError(msg)
    if resp.headers.get("Content-Encoding", "identity").lower() != "identity":
        msg = "manifest is compressed although identity was asked for"
        raise ValueError(msg)
    body = bytearray()
    async for chunk in resp.content.iter_any():
        body += chunk
        if len(body) > MAX_MANIFEST_BYTES:
            msg = f"manifest is larger than {MAX_MANIFEST_BYTES} bytes"
            raise ValueError(msg)
    return body


def _is_text(value: Any) -> TypeGuard[str]:
    """Whether value is a string that can be sent, which a lone surrogate cannot."""
    if not isinstance(value, str):
        return False
    try:
        value.encode()
    except UnicodeEncodeError:
        return False
    return True


def _ota_field(ota: Any, name: str, bad: set[str]) -> str:
    if not isinstance(ota, dict) or (value := ota.get(name)) is None:
        return ""
    if _is_text(value):
        return value
    bad.add(name)
    return ""


def _builds_from_manifest(manifest: dict[str, Any], bad: set[str]) -> dict[str, _Build]:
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
                _ota_field(ota, "path", bad),
                _ota_field(ota, "md5", bad),
                _ota_field(ota, "release_url", bad),
                _ota_field(ota, "summary", bad),
            )
    return chosen


def _version_order(version: str) -> tuple[int, int, int] | None:
    if (match := _VERSION.match(version)) is None:
        return None
    major, minor, patch = match.groups(default="0")
    return int(major), int(minor), int(patch)


def _versions_from_manifest(url: str, manifest: Any) -> list[_Version]:
    """Return the entries of a list of versions that the device considers."""
    if not isinstance(manifest, dict) or not isinstance(
        versions := manifest.get("versions"), list
    ):
        return []
    usable = [
        _Version(order, version, bool(file_url and _SHA256.fullmatch(sha256)))
        for entry in versions
        if isinstance(entry, dict)
        and _is_text(version := entry.get("version"))
        and _is_text(file_url := entry.get("url"))
        and _is_text(sha256 := entry.get("sha256"))
        and (order := _version_order(version)) is not None
    ]
    if ignored := len(versions) - len(usable):
        _LOGGER.debug(
            "Update manifest %s: ignored %d of %d versions with missing or bad fields",
            url_for_log(url),
            ignored,
            len(versions),
        )
    return usable


def _parse_manifest(
    url: str, manifest: Any, etag: str | None, last_modified: str | None
) -> _CachedManifest:
    versions = _versions_from_manifest(url, manifest)
    # Kept even when not valid, so an unchanged one is a 304 and not downloaded again
    if (
        not isinstance(manifest, dict)
        or not isinstance(manifest.get("builds"), list)
        or not _is_text(version := manifest.get("version"))
    ):
        return _CachedManifest("", None, {}, etag, last_modified, versions)
    name = manifest.get("name")
    bad: set[str] = set()
    builds = _builds_from_manifest(manifest, bad)
    _log_bad_fields(url, bad)
    return _CachedManifest(
        version,
        name if _is_text(name) else None,
        builds,
        etag,
        last_modified,
        versions,
    )


def _log_bad_fields(url: str, bad: set[str]) -> None:
    """Log ota fields that are not text: a warning once per URL, then debug until fixed.

    Called with _cache_lock held.
    """
    if not bad:
        _bad_fields.pop(url, None)
        return
    _LOGGER.log(
        logging.DEBUG if _mark(_bad_fields, url) else logging.WARNING,
        "Update manifest %s has ota fields that are not text: %s",
        url_for_log(url),
        ", ".join(sorted(bad)),
    )


async def _fetch(url: str) -> _CachedManifest | None:
    """Download the manifest, or None when that fails."""
    # Only reached when the hello offered checks, which needs aiohttp
    import aiohttp  # noqa: PLC0415

    cached = _manifest_cache.get(url)
    try:
        result = await _download_manifest(
            url,
            cached.etag if cached else None,
            cached.last_modified if cached else None,
        )
    # The device downloads the manifest itself after an empty answer
    except aiohttp.ClientResponseError as err:
        _log_failure(
            url,
            "http",
            "Failed to download update manifest %s: HTTP %s",
            url_for_log(url),
            err.status,
        )
        return None
    # Before ValueError: aiohttp.InvalidURL is both, and its message holds the full URL
    except (aiohttp.ClientError, TimeoutError, OSError) as err:
        # The cause (DNS, refused, TLS) is in the message, except for the errors that hold
        # a URL, maybe with credentials: a bad or non-http one, or where a redirect led
        reason = type(err).__name__
        if not isinstance(
            err,
            (
                aiohttp.InvalidURL,
                aiohttp.NonHttpUrlClientError,
                aiohttp.RedirectClientError,
            ),
        ) and (text := str(err)):
            reason = f"{reason}: {safe_label_str(text, _MAX_LOG_LEN)}"
        _log_failure(
            url,
            type(err).__name__,
            "Failed to download update manifest %s: %s",
            url_for_log(url),
            reason,
        )
        return None
    except ValueError as err:  # too large, compressed, or not JSON
        _log_failure(
            url,
            "body",
            "Failed to read update manifest %s: %s",
            url_for_log(url),
            safe_label_str(str(err), _MAX_LOG_LEN),
        )
        return None
    except Exception as err:  # noqa: BLE001
        # Logged here: the shared download may have no check left waiting for it
        log_unexpected_error(url, err, "Unexpected error downloading update manifest")
        return None
    with _cache_lock:  # the cache is shared by the event loops of all threads
        if result is None:  # unchanged
            # Another download may have evicted it meanwhile
            if url in _manifest_cache:
                _manifest_cache.move_to_end(url)
            return cached
        entry = _parse_manifest(url, *result)
        if entry.etag is None and entry.last_modified is None:
            # Nothing to revalidate it with, so not kept, and an older copy goes too
            _manifest_cache.pop(url, None)
            return entry
        _manifest_cache[url] = entry
        _manifest_cache.move_to_end(url)
        if len(_manifest_cache) > _CACHE_SIZE:
            _manifest_cache.popitem(last=False)
        return entry


def log_unexpected_error(url: str, err: Exception, what: str) -> None:
    """Log an unexpected error of a check of url, from inside its except block.

    A warning with the traceback once per URL and error type, then debug with the error.
    """
    _log_failure(
        url,
        f"unexpected {type(err).__name__}",
        "%s %s: %s: %s",
        what,
        url_for_log(url),
        type(err).__name__,
        safe_label_str(str(err), _MAX_LOG_LEN),
        traceback=True,
    )


def _mark(record: OrderedDict[Any, None], key: Any) -> bool:
    """Add key to a warn-once record, oldest dropped past _CACHE_SIZE; return if it was in it.

    Called with _cache_lock held.
    """
    repeated = key in record
    record[key] = None
    record.move_to_end(key)
    if len(record) > _CACHE_SIZE:
        record.popitem(last=False)
    return repeated


def _clear_failures(url: str) -> None:
    """Forget the failures of url, as a check of it was answered; the next one warns again."""
    with _cache_lock:
        for failure in [failure for failure in _failing if failure[0] == url]:
            del _failing[failure]


def _log_failure(
    url: str, kind: str, msg: str, *args: Any, traceback: bool = False
) -> None:
    """Log a failed check of url as a warning, or at debug while it keeps failing so.

    With traceback, the first one carries the current exception's traceback.
    """
    with _cache_lock:
        repeated = _mark(_failing, (url, kind))
    _LOGGER.log(
        logging.DEBUG if repeated else logging.WARNING,
        msg,
        *args,
        exc_info=traceback and not repeated,
    )


def _drop_in_flight(
    key: tuple[asyncio.AbstractEventLoop, str],
    _task: asyncio.Task[_CachedManifest | None],
) -> None:
    with _in_flight_lock:
        _in_flight.pop(key, None)


def _start_fetch(url: str) -> asyncio.Task[_CachedManifest | None] | None:
    """Return the download of url in flight on this loop, or start one; None over the cap."""
    key = (asyncio.get_running_loop(), url)
    # Admission and registration at once, as the event loops of other threads share the cap;
    # _fetch takes only _cache_lock, so its eager start cannot wait on this lock
    with _in_flight_lock:
        if (task := _in_flight.get(key)) is not None:
            return task
        if len(_in_flight) >= MAX_DOWNLOADS:
            return None
        task = create_eager_task(_fetch(url))
        if not task.done():
            _in_flight[key] = task
            task.add_done_callback(partial(_drop_in_flight, key))
        return task
