"""Test fixtures."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from functools import partial
import reprlib
import socket
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock, create_autospec, patch

import pytest
import pytest_asyncio

from aioesphomeapi.client import APIClient, ConnectionParams
from aioesphomeapi.connection import APIConnection, _import_noise_frame_helper
from aioesphomeapi.host_resolver import AddrInfo, IPv4Sockaddr
from aioesphomeapi.singleton import _SINGLETON_CACHE
from aioesphomeapi.update_manifest import (
    _bad_fields,
    _failing,
    _in_flight,
    _manifest_cache,
)

if TYPE_CHECKING:
    from collections.abc import Generator

    from aioesphomeapi._frame_helper.plain_text import APIPlaintextFrameHelper

from .common import (
    _create_mock_transport_protocol,
    connect,
    connect_client,
    get_mock_async_zeroconf,
    get_mock_connection_params,
    send_plaintext_hello,
)

_MOCK_RESOLVE_RESULT = [
    AddrInfo(
        family=socket.AF_INET,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
        sockaddr=IPv4Sockaddr("10.0.0.512", 6052),
    )
]


class PatchableAPIConnection(APIConnection):
    """Patchable APIConnection for testing."""


class PatchableAPIClient(APIClient):
    """Patchable APIClient for testing."""


@pytest.fixture
def async_zeroconf():
    return get_mock_async_zeroconf()


@pytest.fixture
def resolve_host() -> Generator[AsyncMock]:
    with patch("aioesphomeapi.host_resolver.async_resolve_host") as func:
        func.return_value = _MOCK_RESOLVE_RESULT
        yield func


@pytest.fixture
async def patchable_api_client() -> APIClient:
    return PatchableAPIClient(
        address="127.0.0.1",
        port=6052,
        password=None,
    )


@pytest.fixture
async def auth_client():
    client = PatchableAPIClient(
        address="fake.address",
        port=6052,
        password=None,
    )
    mock_connection = PatchableAPIConnection(
        params=client._params,
        on_stop=client._on_stop,
        debug_enabled=False,
        log_name=client.log_name,
    )
    mock_connection.is_connected = True
    with patch.object(client, "_connection", mock_connection):
        yield client


@pytest.fixture
def connection_params() -> ConnectionParams:
    return get_mock_connection_params()


def mock_on_stop(expected_disconnect: bool) -> None:
    pass


@pytest.fixture
async def conn(connection_params: ConnectionParams) -> APIConnection:
    return PatchableAPIConnection(connection_params, mock_on_stop, True, None)


@pytest.fixture
async def conn_with_password() -> APIConnection:
    params = get_mock_connection_params()
    params.password = "password"  # noqa: S105
    return PatchableAPIConnection(params, mock_on_stop, True, None)


@pytest.fixture
async def noise_conn() -> APIConnection:
    # Pre-resolve the noise frame helper so connection setup takes the warm
    # inline path; the cold executor import is covered in test_lazy_imports.
    _import_noise_frame_helper()
    params = get_mock_connection_params()
    params.noise_psk = "QRTIErOb/fcE9Ukd/5qA3RGYMn0Y+p06U58SCtOXvPc="
    return PatchableAPIConnection(params, mock_on_stop, True, None)


@pytest.fixture
async def conn_with_expected_name() -> APIConnection:
    params = get_mock_connection_params()
    params.expected_name = "test"
    return PatchableAPIConnection(params, mock_on_stop, True, None)


@pytest.fixture
async def aiohappyeyeballs_start_connection():
    with patch("aioesphomeapi.connection.aiohappyeyeballs.start_connection") as func:
        mock_socket = create_autospec(socket.socket, spec_set=True, instance=True)
        mock_socket.type = socket.SOCK_STREAM
        mock_socket.fileno.return_value = 1
        mock_socket.getpeername.return_value = ("10.0.0.512", 323)
        func.return_value = mock_socket
        yield func


@pytest_asyncio.fixture(name="plaintext_connect_task_no_login")
async def plaintext_connect_task_no_login(
    conn: APIConnection,
    resolve_host,
    aiohappyeyeballs_start_connection,
) -> tuple[APIConnection, asyncio.Transport, APIPlaintextFrameHelper, asyncio.Task]:
    loop = asyncio.get_running_loop()
    transport = MagicMock()
    connected = asyncio.Event()

    with patch.object(
        loop,
        "create_connection",
        side_effect=partial(_create_mock_transport_protocol, transport, connected),
    ):
        connect_task = asyncio.create_task(connect(conn, login=False))
        await connected.wait()
        yield conn, transport, conn._frame_helper, connect_task
        conn.force_disconnect()


@pytest_asyncio.fixture(name="plaintext_connect_task_expected_name")
async def plaintext_connect_task_no_login_with_expected_name(
    conn_with_expected_name: APIConnection,
    resolve_host,
    aiohappyeyeballs_start_connection,
) -> tuple[APIConnection, asyncio.Transport, APIPlaintextFrameHelper, asyncio.Task]:
    event_loop = asyncio.get_running_loop()
    transport = MagicMock()
    connected = asyncio.Event()

    with patch.object(
        event_loop,
        "create_connection",
        side_effect=partial(_create_mock_transport_protocol, transport, connected),
    ):
        connect_task = asyncio.create_task(
            connect(conn_with_expected_name, login=False)
        )
        await connected.wait()
        yield (
            conn_with_expected_name,
            transport,
            conn_with_expected_name._frame_helper,
            connect_task,
        )
        conn_with_expected_name.force_disconnect()


@pytest_asyncio.fixture(name="plaintext_connect_task_with_login")
async def plaintext_connect_task_with_login(
    conn_with_password: APIConnection,
    resolve_host,
    aiohappyeyeballs_start_connection,
) -> tuple[APIConnection, asyncio.Transport, APIPlaintextFrameHelper, asyncio.Task]:
    transport = MagicMock()
    connected = asyncio.Event()
    event_loop = asyncio.get_running_loop()

    with patch.object(
        event_loop,
        "create_connection",
        side_effect=partial(_create_mock_transport_protocol, transport, connected),
    ):
        connect_task = asyncio.create_task(connect(conn_with_password, login=True))
        await connected.wait()
        yield (
            conn_with_password,
            transport,
            conn_with_password._frame_helper,
            connect_task,
        )
        conn_with_password.force_disconnect()


@pytest_asyncio.fixture(name="api_client")
async def api_client(
    resolve_host, aiohappyeyeballs_start_connection
) -> tuple[APIClient, APIConnection, asyncio.Transport, APIPlaintextFrameHelper]:
    event_loop = asyncio.get_running_loop()
    protocol: APIPlaintextFrameHelper | None = None
    transport = MagicMock()
    connected = asyncio.Event()
    client = APIClient(
        address="mydevice.local",
        port=6052,
        password=None,
    )

    with (
        patch.object(
            event_loop,
            "create_connection",
            side_effect=partial(_create_mock_transport_protocol, transport, connected),
        ),
        patch("aioesphomeapi.client.APIConnection", PatchableAPIConnection),
    ):
        connect_task = asyncio.create_task(connect_client(client, login=False))
        await connected.wait()
        conn = client._connection
        protocol = conn._frame_helper
        send_plaintext_hello(protocol)
        await connect_task
        transport.reset_mock()
        yield client, conn, transport, protocol
        conn.force_disconnect()


def get_scheduled_timer_handles(
    loop: asyncio.AbstractEventLoop,
) -> list[asyncio.TimerHandle]:
    """Return a list of scheduled TimerHandles."""
    handles: list[asyncio.TimerHandle] = loop._scheduled  # type: ignore[attr-defined]
    return handles


@contextmanager
def long_repr_strings() -> Generator[None]:
    """Increase reprlib maxstring and maxother to 300."""
    arepr = reprlib.aRepr
    original_maxstring = arepr.maxstring
    original_maxother = arepr.maxother
    arepr.maxstring = 300
    arepr.maxother = 300
    try:
        yield
    finally:
        arepr.maxstring = original_maxstring
        arepr.maxother = original_maxother


@pytest.fixture(autouse=True)
def _clear_singleton_cache() -> Generator[None]:
    """Reset the global singleton and update manifest caches between tests.

    A Future from a previous test's event loop must not be awaited from
    the current test's loop — otherwise Python 3.14 raises
    "await wasn't used with future".
    """
    _SINGLETON_CACHE.clear()
    _manifest_cache.clear()
    _failing.clear()
    _bad_fields.clear()
    _in_flight.clear()
    yield
    _SINGLETON_CACHE.clear()
    _manifest_cache.clear()
    _failing.clear()
    _bad_fields.clear()
    _in_flight.clear()


@pytest.fixture(autouse=True)
def verify_no_lingering_tasks() -> Generator[None]:
    """Verify that all tasks are cleaned up."""
    try:
        event_loop = asyncio.get_running_loop()
    except RuntimeError:
        # No event loop running, nothing to verify
        yield
        return

    tasks_before = asyncio.all_tasks(event_loop)
    yield

    tasks = asyncio.all_tasks(event_loop) - tasks_before
    for task in tasks:
        pytest.fail(f"Task still running: {task!r}")
        task.cancel()
    if tasks:
        event_loop.run_until_complete(asyncio.wait(tasks))

    for handle in get_scheduled_timer_handles(event_loop):
        if not handle.cancelled():
            with long_repr_strings():
                pytest.fail(f"Lingering timer after test {handle!r}")
                handle.cancel()
