from __future__ import annotations

import asyncio
from ipaddress import IPv4Address, IPv6Address, ip_address
import socket
from typing import TYPE_CHECKING, Any
from unittest.mock import ANY, AsyncMock, MagicMock, Mock, patch

import pytest
from zeroconf.asyncio import AsyncServiceInfo, AsyncZeroconf

if TYPE_CHECKING:
    from zeroconf import Zeroconf

from aioesphomeapi.core import (
    APIConnectionError,
    ResolveAPIError,
    ResolveTimeoutAPIError,
)
import aioesphomeapi.host_resolver as hr
from aioesphomeapi.host_resolver import RESOLVE_TIMEOUT, AddrInfo

TEST_IPv6 = IPv6Address("2001:db8:85a3::8a2e:370:7334")
TEST_IPv4 = IPv4Address("10.0.0.42")


@pytest.fixture
def addr_infos() -> list[AddrInfo]:
    return [
        hr.AddrInfo(
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
            sockaddr=hr.IPv4Sockaddr(address=str(TEST_IPv4), port=6052),
        ),
        hr.AddrInfo(
            family=socket.AF_INET6,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
            sockaddr=hr.IPv6Sockaddr(
                address=str(TEST_IPv6),
                port=6052,
                flowinfo=0,
                scope_id=0,
            ),
        ),
    ]


@pytest.fixture
def mock_getaddrinfo() -> list[tuple[int, int, int, str, tuple[str, int]]]:
    """Return a list of getaddrinfo results."""
    return [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "canon1",
            (str(TEST_IPv4), 6052),
        ),
        (
            socket.AF_INET6,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "canon2",
            (str(TEST_IPv6), 6052, 0, 0),
        ),
    ]


async def test_resolve_host_zeroconf(async_zeroconf: AsyncZeroconf, addr_infos):
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.ip_addresses_by_version.side_effect = [
        [TEST_IPv4],
        [TEST_IPv6],
    ]
    info.async_request = AsyncMock(return_value=True)
    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch("zeroconf.asyncio.AsyncZeroconf", return_value=async_zeroconf),
    ):
        ret = await hr._async_resolve_short_host_zeroconf(async_zeroconf, "asdf", 6052)

    info.async_request.assert_called_once()
    assert ret == addr_infos


async def test_resolve_host_passed_zeroconf(addr_infos, async_zeroconf):
    info = MagicMock(auto_spec=AsyncServiceInfo)
    ipv6 = IPv6Address("2001:db8:85a3::8a2e:370:7334%0")
    info.ip_addresses_by_version.side_effect = [
        [ip_address(b"\n\x00\x00*")],
        [ipv6],
    ]
    info.async_request = AsyncMock(return_value=True)
    with patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info):
        ret = await hr._async_resolve_short_host_zeroconf(async_zeroconf, "asdf", 6052)

    info.async_request.assert_called_once()
    assert ret == addr_infos
    await asyncio.sleep(0.1)


async def test_resolve_host_zeroconf_empty(async_zeroconf: AsyncZeroconf):
    with patch("zeroconf.asyncio.AsyncServiceInfo.async_request") as mock_async_request:
        ret = await hr._async_resolve_short_host_zeroconf(
            async_zeroconf, "asdf.local", 6052
        )
    assert mock_async_request.call_count == 1
    assert ret == []


async def test_resolve_host_zeroconf_fails(async_zeroconf: AsyncZeroconf):
    with (
        patch(
            "zeroconf.asyncio.AsyncServiceInfo.async_request",
            side_effect=Exception("no buffers"),
        ),
        pytest.raises(ResolveAPIError, match="no buffers"),
    ):
        await hr._async_resolve_short_host_zeroconf(async_zeroconf, "asdf.local", 6052)


@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo", return_value=[])
async def test_resolve_host_zeroconf_fails_end_to_end(async_zeroconf: AsyncZeroconf):
    with (
        patch(
            "aioesphomeapi.host_resolver.ZeroconfManager.get_async_zeroconf",
            side_effect=Exception("no buffers"),
        ),
        pytest.raises(ResolveAPIError, match="no buffers"),
    ):
        await hr.async_resolve_host(["asdf.local"], 6052)


async def test_resolve_host_getaddrinfo(addr_infos):
    event_loop = asyncio.get_running_loop()
    with patch.object(event_loop, "getaddrinfo") as mock:
        mock.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "canon1",
                ("10.0.0.42", 6052),
            ),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "canon2",
                ("2001:db8:85a3::8a2e:370:7334", 6052, 0, 0),
            ),
            (-1, socket.SOCK_STREAM, socket.IPPROTO_TCP, "canon3", ("10.0.0.42", 6052)),
        ]
        ret = await hr._async_resolve_host_getaddrinfo("example.com", 6052)

        assert ret == addr_infos


async def test_resolve_host_getaddrinfo_filters_unspecified(addr_infos):
    """Unspecified addresses from sinkhole DNS answers are dropped."""
    event_loop = asyncio.get_running_loop()
    with patch.object(event_loop, "getaddrinfo") as mock:
        mock.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "canon1",
                ("0.0.0.0", 6052),  # noqa: S104
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "canon1",
                ("10.0.0.42", 6052),
            ),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "canon2",
                ("::", 6052, 0, 0),
            ),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "canon2",
                ("2001:db8:85a3::8a2e:370:7334", 6052, 0, 0),
            ),
        ]
        ret = await hr._async_resolve_host_getaddrinfo("example.com", 6052)

        assert ret == addr_infos


async def test_resolve_host_getaddrinfo_all_unspecified():
    """An all-unspecified getaddrinfo answer raises ResolveAPIError."""
    event_loop = asyncio.get_running_loop()
    with patch.object(event_loop, "getaddrinfo") as mock:
        mock.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "canon1",
                ("0.0.0.0", 6052),  # noqa: S104
            ),
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "canon2",
                ("::", 6052, 0, 0),
            ),
        ]
        with pytest.raises(ResolveAPIError, match="only unspecified addresses"):
            await hr._async_resolve_host_getaddrinfo("example.com", 6052)


async def test_resolve_host_getaddrinfo_oserror():
    event_loop = asyncio.get_running_loop()
    with patch.object(event_loop, "getaddrinfo") as mock:
        mock.side_effect = OSError()
        with pytest.raises(APIConnectionError):
            await hr._async_resolve_host_getaddrinfo("example.com", 6052)


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_mdns_and_dns(resolve_addr, resolve_zc, addr_infos):
    resolve_zc.return_value = addr_infos
    ret = await hr.async_resolve_host(["example.local"], 6052)

    resolve_zc.assert_called_once_with(ANY, "example", 6052, timeout=RESOLVE_TIMEOUT)
    # Now we call getaddrinfo twice - with and without .local suffix
    assert resolve_addr.call_count == 2
    resolve_addr.assert_any_call("example.local", 6052)
    resolve_addr.assert_any_call("example", 6052)
    assert ret == addr_infos


async def test_resolve_host_mdns_and_dns_slow_mdns_wins(
    addr_infos: list[AddrInfo],
) -> None:
    """Test making network requests for mDNS and DNS resolution with mDNS winning."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [
        [TEST_IPv4],
        [TEST_IPv6],
    ]

    async def slow_async_request(self, zc: Zeroconf, *args: Any, **kwargs: Any) -> bool:
        await asyncio.sleep(0)
        return True

    info.async_request = slow_async_request

    async def slow_getaddrinfo(
        *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        await asyncio.sleep(0.1)
        return []

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", slow_getaddrinfo),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert ret == addr_infos


async def test_resolve_host_mdns_and_dns_exception_mdns_wins(
    addr_infos: list[AddrInfo],
) -> None:
    """Test making network requests DNS exception and mDNS winning."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [
        [TEST_IPv4],
        [TEST_IPv6],
    ]

    async def fast_async_request(self, zc: Zeroconf, *args: Any, **kwargs: Any) -> bool:
        await asyncio.sleep(0)
        return True

    info.async_request = fast_async_request

    async def slow_getaddrinfo(
        *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        raise OSError(None, "DNS exception")

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", slow_getaddrinfo),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert ret == addr_infos


async def test_resolve_host_mdns_and_dns_fast_mdns_wins(
    addr_infos: list[AddrInfo],
) -> None:
    """Test making network requests for mDNS and DNS resolution with mDNS winning."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [
        [TEST_IPv4],
        [TEST_IPv6],
    ]

    async def fast_async_request(self, zc: Zeroconf, *args: Any, **kwargs: Any) -> bool:
        return True

    info.async_request = fast_async_request

    async def slow_getaddrinfo(
        *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        await asyncio.sleep(0.1)
        return []

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", slow_getaddrinfo),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert ret == addr_infos


async def test_resolve_host_mdns_and_dns_slow_dns_wins(
    addr_infos: list[AddrInfo],
    mock_getaddrinfo: list[tuple[int, int, int, str, tuple[str, int]]],
) -> None:
    """Test making network requests for mDNS and DNS resolution with DNS winning."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [
        [TEST_IPv4],
        [TEST_IPv6],
    ]

    async def slow_async_request(self, zc: Zeroconf, *args: Any, **kwargs: Any) -> bool:
        await asyncio.sleep(0.1)
        return False

    info.async_request = slow_async_request

    call_count = 0

    async def slow_getaddrinfo(
        *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        nonlocal call_count
        call_count += 1
        # Only return results for the first call to avoid duplicates
        if call_count == 1:
            await asyncio.sleep(0)
            return mock_getaddrinfo
        # Ensure async execution
        await asyncio.sleep(0)
        return mock_getaddrinfo

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", slow_getaddrinfo),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert ret == addr_infos


async def test_resolve_host_mdns_and_mdns_exception_dns_wins(
    addr_infos: list[AddrInfo],
    mock_getaddrinfo: list[tuple[int, int, int, str, tuple[str, int]]],
) -> None:
    """Test making mDNS exception with DNS winning."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.return_value = []

    async def exception_async_request(
        self, zc: Zeroconf, *args: Any, **kwargs: Any
    ) -> bool:
        raise OSError(None, "mDNS exception")

    info.async_request = exception_async_request

    call_count = 0

    async def fast_getaddrinfo(
        *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        nonlocal call_count
        call_count += 1
        # Only return results for the first call to avoid duplicates
        if call_count == 1:
            await asyncio.sleep(0)
            return mock_getaddrinfo
        # Ensure async execution
        await asyncio.sleep(0)
        return mock_getaddrinfo

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", fast_getaddrinfo),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert ret == addr_infos


async def test_resolve_host_mdns_and_mdns_no_results_dns_wins(
    addr_infos: list[AddrInfo],
    mock_getaddrinfo: list[tuple[int, int, int, str, tuple[str, int]]],
) -> None:
    """Test making mDNS no results with DNS winning."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.return_value = []
    info.async_request = AsyncMock(return_value=False)

    call_count = 0

    async def fast_getaddrinfo(
        *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        nonlocal call_count
        call_count += 1
        # Only return results for the first call to avoid duplicates
        if call_count == 1:
            await asyncio.sleep(0)
            return mock_getaddrinfo
        # Ensure async execution
        await asyncio.sleep(0)
        return mock_getaddrinfo

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", fast_getaddrinfo),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert ret == addr_infos


async def test_resolve_host_mdns_and_dns_fast_dns_wins(
    addr_infos: list[AddrInfo],
    mock_getaddrinfo: list[tuple[int, int, int, str, tuple[str, int]]],
) -> None:
    """Test making network requests for mDNS and DNS resolution with DNS winning."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.return_value = []

    async def slow_async_request(self, zc: Zeroconf, *args: Any, **kwargs: Any) -> bool:
        await asyncio.sleep(0.1)
        return False

    info.async_request = slow_async_request

    async def fast_getaddrinfo(
        host: str, *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        # Only return results for example.local, not the stripped version
        if host == "example.local":
            # Small await to ensure truly async but still fast
            await asyncio.sleep(0)
            return mock_getaddrinfo
        if host == "example":
            # Ensure async execution for stripped version
            await asyncio.sleep(0)
            return mock_getaddrinfo
        msg = "Unexpected host"
        raise OSError(msg)

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", fast_getaddrinfo),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert ret == addr_infos


async def test_resolve_host_mdns_cache(addr_infos: list[AddrInfo]) -> None:
    """Test not requests for DNS are made when we can use the mDNS cache."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=True)
    info.ip_addresses_by_version.side_effect = [
        [TEST_IPv4],
        [TEST_IPv6],
    ]
    info.async_request = AsyncMock(return_value=False)
    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo") as mock_getaddrinfo,
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert not mock_getaddrinfo.called
    assert not info.async_request.called
    assert ret == addr_infos


async def test_resolve_host_mdns_and_mdns_both_fail(
    addr_infos: list[AddrInfo],
    mock_getaddrinfo: list[tuple[int, int, int, str, tuple[str, int]]],
) -> None:
    """Test mDNS and DNS resolution both fail."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.return_value = []
    info.async_request = AsyncMock(return_value=False)

    async def fast_fail_getaddrinfo(
        *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        raise OSError(None, "DNS exception")

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", fast_fail_getaddrinfo),
        pytest.raises(ResolveAPIError, match="DNS exception"),
    ):
        await hr.async_resolve_host(["example.local"], 6052)


async def test_resolve_host_mdns_and_dns_slow_all_timeout(
    addr_infos: list[AddrInfo],
    mock_getaddrinfo: list[tuple[int, int, int, str, tuple[str, int]]],
) -> None:
    """Test making network requests for mDNS and DNS resolution with DNS winning."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [
        [TEST_IPv4],
        [TEST_IPv6],
    ]

    async def slow_async_request(self, zc: Zeroconf, *args: Any, **kwargs: Any) -> bool:
        await asyncio.sleep(2)
        return False

    info.async_request = slow_async_request

    async def slow_getaddrinfo(
        *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        await asyncio.sleep(2)
        return mock_getaddrinfo

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", slow_getaddrinfo),
        pytest.raises(ResolveTimeoutAPIError, match="x"),
    ):
        await hr.async_resolve_host(["example.local"], 6052, timeout=0.01)


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_mdns_empty(resolve_addr, resolve_zc, addr_infos):
    resolve_zc.return_value = []
    resolve_addr.return_value = addr_infos
    ret = await hr.async_resolve_host(["example.local"], 6052)

    resolve_zc.assert_called_once_with(ANY, "example", 6052, timeout=RESOLVE_TIMEOUT)
    # Now we call getaddrinfo twice - with and without .local suffix
    assert resolve_addr.call_count == 2
    resolve_addr.assert_any_call("example.local", 6052)
    resolve_addr.assert_any_call("example", 6052)
    # Both calls might succeed and return results, leading to duplicates
    # Check that we have the expected addresses (possibly duplicated)
    assert len(ret) >= len(addr_infos)
    # Verify the addresses are correct (even if duplicated)
    for addr in addr_infos:
        assert addr in ret


@patch("zeroconf.asyncio.AsyncServiceInfo.async_request", return_value=False)
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_mdns_no_results(resolve_addr, addr_infos):
    resolve_addr.return_value = addr_infos
    with pytest.raises(ResolveAPIError):
        await hr.async_resolve_host(["example.local"], 6052)


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_addrinfo(resolve_addr, resolve_zc, addr_infos):
    resolve_addr.return_value = addr_infos
    ret = await hr.async_resolve_host(["example.com"], 6052)

    resolve_zc.assert_not_called()
    resolve_addr.assert_called_once_with("example.com", 6052)
    assert ret == addr_infos


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_addrinfo_empty(resolve_addr, resolve_zc, addr_infos):
    resolve_addr.return_value = []
    with pytest.raises(APIConnectionError):
        await hr.async_resolve_host(["example.com"], 6052)

    resolve_zc.assert_not_called()
    resolve_addr.assert_called_once_with("example.com", 6052)


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_with_local_suffix_strips_suffix(
    resolve_addr, resolve_zc, addr_infos
):
    """Test that .local hostnames try both with and without the suffix."""
    resolve_addr.return_value = addr_infos
    resolve_zc.return_value = []

    ret = await hr.async_resolve_host(["example.local"], 6052)

    # Should attempt both with and without .local suffix
    assert resolve_addr.call_count == 2
    resolve_addr.assert_any_call("example.local", 6052)
    resolve_addr.assert_any_call("example", 6052)
    # Both calls might succeed and return results, leading to duplicates
    assert len(ret) >= len(addr_infos)
    for addr in addr_infos:
        assert addr in ret


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_with_local_dot_suffix_strips_suffix(
    resolve_addr, resolve_zc, addr_infos
):
    """Test that .local. hostnames also get stripped correctly."""
    resolve_addr.return_value = addr_infos
    resolve_zc.return_value = []

    ret = await hr.async_resolve_host(["example.local."], 6052)

    # Should attempt both with and without .local. suffix
    assert resolve_addr.call_count == 2
    resolve_addr.assert_any_call("example.local.", 6052)
    resolve_addr.assert_any_call("example", 6052)
    assert ret == addr_infos


def test_remove_local_suffix():
    """Test the _remove_local_suffix helper function."""
    assert hr._remove_local_suffix("example.local") == "example"
    assert hr._remove_local_suffix("example.local.") == "example"
    assert hr._remove_local_suffix("example.com") == "example.com"
    assert hr._remove_local_suffix("example") == "example"
    assert hr._remove_local_suffix("test.example.local") == "test.example"
    assert hr._remove_local_suffix("test.example.local.") == "test.example"
    # RFC 4343 / RFC 6762 §16: DNS / mDNS labels are case-insensitive.
    assert hr._remove_local_suffix("example.LOCAL") == "example"
    assert hr._remove_local_suffix("example.Local.") == "example"
    assert hr._remove_local_suffix("EXAMPLE.local") == "EXAMPLE"
    assert hr._remove_local_suffix("EXAMPLE.LOCAL") == "EXAMPLE"


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_with_uppercase_local_suffix_strips_suffix(
    resolve_addr, resolve_zc, addr_infos
):
    """Test that uppercase .LOCAL hostnames also trigger the stripped fallback."""
    resolve_addr.return_value = addr_infos
    resolve_zc.return_value = []

    ret = await hr.async_resolve_host(["example.LOCAL"], 6052)

    assert resolve_addr.call_count == 2
    resolve_addr.assert_any_call("example.LOCAL", 6052)
    resolve_addr.assert_any_call("example", 6052)
    assert len(ret) >= len(addr_infos)
    for addr in addr_infos:
        assert addr in ret


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_numeric_hostname_no_stripped_fallback(
    resolve_addr, resolve_zc, addr_infos
):
    """Test that numeric .local hostnames don't try getaddrinfo on stripped name.

    Purely numeric hostnames like "1234" get misinterpreted as decimal IP addresses
    by socket.getaddrinfo (e.g., "1234" becomes 0.0.4.210). This test verifies that
    we skip the stripped-suffix fallback for numeric hostnames.
    """
    resolve_addr.return_value = addr_infos
    resolve_zc.return_value = addr_infos

    ret = await hr.async_resolve_host(["1234.local"], 6052)

    # Should only call getaddrinfo with the full hostname, NOT the stripped "1234"
    # because "1234" would be misinterpreted as IP address 0.0.4.210
    resolve_addr.assert_called_once_with("1234.local", 6052)
    assert ret == addr_infos


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_alphanumeric_hostname_uses_stripped_fallback(
    resolve_addr, resolve_zc, addr_infos
):
    """Test that alphanumeric hostnames still use the stripped fallback.

    Non-purely-numeric hostnames should still try both with and without
    the .local suffix for compatibility.
    """
    resolve_addr.return_value = addr_infos
    resolve_zc.return_value = []

    await hr.async_resolve_host(["device123.local"], 6052)

    # Should call getaddrinfo with both the full hostname and stripped version
    assert resolve_addr.call_count == 2
    resolve_addr.assert_any_call("device123.local", 6052)
    resolve_addr.assert_any_call("device123", 6052)


async def test_resolve_host_local_suffix_fallback_wins(
    addr_infos: list[AddrInfo],
    mock_getaddrinfo: list[tuple[int, int, int, str, tuple[str, int]]],
) -> None:
    """Test that when .local DNS fails but stripped version succeeds."""
    loop = asyncio.get_running_loop()
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)

    async def slow_async_request(self, zc: Zeroconf, *args: Any, **kwargs: Any) -> bool:
        await asyncio.sleep(0.1)
        return False

    info.async_request = slow_async_request

    call_count = 0

    async def getaddrinfo_with_fallback(
        host: str, *args: Any, **kwargs: Any
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        nonlocal call_count
        call_count += 1
        if host == "example.local":
            # .local resolution fails
            msg = "Name or service not known"
            raise OSError(msg)
        if host == "example":
            # Stripped version succeeds
            return mock_getaddrinfo
        msg = "Unexpected host"
        raise OSError(msg)

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", getaddrinfo_with_fallback),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert ret == addr_infos
    assert call_count == 2  # Both .local and stripped version attempted


@patch("aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf")
@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_with_address(resolve_addr, resolve_zc):
    resolve_zc.return_value = []
    resolve_addr.return_value = addr_infos
    ret = await hr.async_resolve_host(["127.0.0.1"], 6052)

    resolve_zc.assert_not_called()
    resolve_addr.assert_not_called()
    assert ret == [
        hr.AddrInfo(
            family=socket.AddressFamily.AF_INET,
            type=socket.SocketKind.SOCK_STREAM,
            proto=6,
            sockaddr=hr.IPv4Sockaddr(address="127.0.0.1", port=6052),
        )
    ]


async def test_resolve_host_zeroconf_service_info_oserror(
    async_zeroconf: AsyncZeroconf, addr_infos
):
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.ip_addresses_by_version.return_value = [
        ip_address(b"\n\x00\x00*"),
        ip_address(b" \x01\r\xb8\x85\xa3\x00\x00\x00\x00\x8a.\x03ps4"),
    ]
    info.async_request = AsyncMock(return_value=True)
    with (
        patch(
            "zeroconf.asyncio.AsyncServiceInfo.async_request",
            side_effect=OSError("out of buffers"),
        ),
        patch("zeroconf.asyncio.AsyncZeroconf", return_value=async_zeroconf),
        pytest.raises(ResolveAPIError, match="out of buffers"),
    ):
        await hr._async_resolve_short_host_zeroconf(async_zeroconf, "asdf", 6052)


@patch("aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo")
async def test_resolve_host_create_zeroconf_oserror(
    resolve_addr, async_zeroconf: AsyncZeroconf, addr_infos
):
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.ip_addresses_by_version.return_value = [
        ip_address(b"\n\x00\x00*"),
        ip_address(b" \x01\r\xb8\x85\xa3\x00\x00\x00\x00\x8a.\x03ps4"),
    ]
    info.async_request = AsyncMock(return_value=True)
    with (
        patch(
            "zeroconf.asyncio.AsyncZeroconf",
            side_effect=OSError("out of buffers"),
        ),
        pytest.raises(ResolveAPIError, match="out of buffers"),
    ):
        await hr.async_resolve_host(["asdf.local"], 6052)


def test_scope_id_to_int():
    assert hr._scope_id_to_int("123") == 123
    assert hr._scope_id_to_int(socket.if_indextoname(1)) == 1
    assert hr._scope_id_to_int(None) == 0


@pytest.mark.asyncio
async def test_async_resolve_host_parent_cancel_during_sibling_cleanup():
    """Test parent task cancellation during sibling cleanup propagates.

    Exercises the gather-based cleanup path under cancellation. After
    getting a result for one host the resolver cancels the remaining
    sibling tasks for that host. If the parent task is cancelled during
    that cleanup the cancellation must propagate as ``CancelledError``
    so that ``TaskGroup`` / ``asyncio.timeout`` semantics are preserved.

    Note: this test passes against both the buggy
    ``with suppress(CancelledError): await task`` version and the
    ``await asyncio.gather(..., return_exceptions=True)`` fix because
    asyncio's ``cancelling()`` machinery still propagates the
    cancellation through later yield points even when ``suppress``
    swallows it at the immediate await. The fix is correct per Python
    docs ("user code that catches CancelledError must call uncancel() if
    suppressing it") and this test exercises the new code path under
    cancellation, but it is not a strict before/after regression test.
    """
    success_event = asyncio.Event()
    cleanup_block = asyncio.Event()

    async def fast_succeed(host: str, port: int):
        await success_event.wait()
        return [
            hr.AddrInfo(
                family=socket.AF_INET,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
                sockaddr=hr.IPv4Sockaddr(address="192.168.1.100", port=port),
            )
        ]

    async def slow_zeroconf(*args, **kwargs):
        # Use a try/finally to delay completion of cancellation cleanup,
        # so the parent task has a chance to be cancelled while
        # ``_async_resolve_host`` is awaiting the cancelled child.
        try:
            await asyncio.Event().wait()
        finally:
            await cleanup_block.wait()
        return []

    with (
        patch(
            "aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo",
            side_effect=fast_succeed,
        ),
        patch(
            "aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf",
            side_effect=slow_zeroconf,
        ),
    ):
        task = asyncio.create_task(
            hr.async_resolve_host(["device.local"], 6053, timeout=30.0)
        )
        # Let other tasks start.
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        # Resolve the fast path; the resolver will then attempt to
        # cancel the slow zeroconf sibling and await it inside the
        # ``while resolve_task_to_host:`` loop.
        success_event.set()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        # Cancel the parent task while it is parked on the gather of
        # the still-cleaning-up sibling, then unblock the sibling so it
        # can finish.
        assert task.cancel() is True
        cleanup_block.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert task.cancelled()


@pytest.mark.asyncio
async def test_async_resolve_host_finally_shield_drains_cleanup_on_cancel():
    """Test the finally cleanup gather is shielded against parent cancel.

    The ``finally`` block in ``_async_resolve_host`` cancels remaining
    child tasks and awaits ``asyncio.gather(...)``. ``gather`` is
    itself a cancellation point, so a parent-task cancellation arriving
    here would interrupt draining the cancelled children, leaving them
    cancelled-but-not-awaited and potentially logging
    ``Task was destroyed but it is pending``.

    The fix wraps the gather in ``asyncio.shield`` and, on
    ``CancelledError``, finishes awaiting the cleanup before re-raising.
    This test verifies that:

    1. ``CancelledError`` still propagates to the caller.
    2. The cleanup gather is fully drained — i.e. the slow child task's
       ``finally`` block runs to completion (its ``cleanup_finished``
       event is set) before the parent task ends.
    """
    cleanup_block = asyncio.Event()
    cleanup_finished = asyncio.Event()
    in_finally = asyncio.Event()
    fast_event = asyncio.Event()

    async def fast_succeed(host: str, port: int):
        if host == "working":
            await fast_event.wait()
            return [
                hr.AddrInfo(
                    family=socket.AF_INET,
                    type=socket.SOCK_STREAM,
                    proto=socket.IPPROTO_TCP,
                    sockaddr=hr.IPv4Sockaddr(address="192.168.1.100", port=port),
                )
            ]
        # ``slow`` host hangs forever; we will reach the resolver's
        # ``finally`` block via timeout/cancel, where its task is
        # cancelled and its ``finally`` then waits for ``cleanup_block``.
        try:
            in_finally.set()
            await asyncio.Event().wait()
        finally:
            await cleanup_block.wait()
            cleanup_finished.set()

    with patch(
        "aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo",
        side_effect=fast_succeed,
    ):
        task = asyncio.create_task(
            hr.async_resolve_host(["working", "slow"], 6053, timeout=30.0)
        )
        # Let the resolver register both child tasks. We do not set
        # ``fast_event`` so the resolver stays parked on
        # ``asyncio.wait`` with both children pending.
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await in_finally.wait()
        # Cancel the resolver task. CancelledError is raised inside
        # ``_async_resolve_host``'s ``try`` block at the
        # ``await asyncio.wait`` and control jumps to the ``finally``
        # block. The finally cancels the slow child and gathers it.
        # Because the slow child's own finally awaits ``cleanup_block``,
        # the resolver is now parked on ``asyncio.shield(cleanup)``.
        assert task.cancel() is True
        # Yield so the resolver enters the shielded gather.
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        # Cancel the resolver task a second time to simulate a parent
        # cancellation arriving while the shielded cleanup is running.
        # Without ``shield`` this would interrupt the gather and leave
        # the slow child cancelled-but-not-awaited.
        task.cancel()
        await asyncio.sleep(0)
        # Now release the slow child so its finally can complete.
        cleanup_block.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert task.cancelled()
        # The slow child's finally block must have run to completion;
        # if shield were missing, the gather would have been interrupted
        # and ``cleanup_finished`` would not be set.
        assert cleanup_finished.is_set()


@pytest.mark.asyncio
async def test_async_resolve_host_partial_success_with_timeout():
    """Test that partial resolution succeeds even if some hosts timeout."""

    async def mock_getaddrinfo(host: str, port: int):
        if host == "working.local":
            # Return immediately for working host
            return [
                hr.AddrInfo(
                    family=socket.AF_INET,
                    type=socket.SOCK_STREAM,
                    proto=socket.IPPROTO_TCP,
                    sockaddr=hr.IPv4Sockaddr(address="192.168.1.100", port=port),
                )
            ]
        # Hang forever for non-working hosts to simulate timeout
        await asyncio.sleep(100)
        return []

    async def mock_zeroconf(*args, **kwargs):
        await asyncio.sleep(100)  # Also timeout mDNS
        return []

    with (
        patch(
            "aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo",
            side_effect=mock_getaddrinfo,
        ),
        patch(
            "aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf",
            side_effect=mock_zeroconf,
        ),
    ):
        # Should succeed with the working host even though others timeout
        results = await hr.async_resolve_host(
            ["timeout1.local", "working.local", "timeout2.local"],
            6053,
            timeout=0.5,  # Short timeout for test
        )

        assert len(results) == 1
        assert results[0].sockaddr.address == "192.168.1.100"
        assert results[0].sockaddr.port == 6053


async def test_resolve_host_stripped_dns_wins_preserves_ipv6_mdns() -> None:
    """A fast IPv4-only DNS fallback must not discard a dual-stack mDNS answer.

    The bare-hostname (stripped-.local) DNS lookup resolves to IPv4 only and
    returns before mDNS. The resolver must still surface the device's IPv6
    addresses by waiting out the bounded mDNS grace and unioning the results.
    """
    loop = asyncio.get_running_loop()

    # mDNS: dual-stack, but slower than the DNS fallback so DNS wins the race.
    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [
        [TEST_IPv6],  # IPVersion.V6Only
        [TEST_IPv4],  # IPVersion.V4Only
    ]

    async def slow_mdns_request(
        self: object, zc: object, *args: Any, **kwargs: Any
    ) -> bool:
        await asyncio.sleep(0.05)
        return True

    info.async_request = slow_mdns_request  # type: ignore[method-assign]

    async def getaddrinfo_ipv4_only(
        host: str, *args: Any, **kwargs: Any
    ) -> list[tuple]:
        if host == "example.local":
            msg = "Name or service not known"
            raise OSError(None, msg)
        if host == "example":
            await asyncio.sleep(0)
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "canon",
                    (str(TEST_IPv4), 6052),
                )
            ]
        msg = f"Unexpected host {host}"
        raise OSError(None, msg)

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", getaddrinfo_ipv4_only),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    families = {a.family for a in ret}
    assert socket.AF_INET6 in families, "IPv6 mDNS candidate was discarded"
    assert socket.AF_INET in families, "DNS fallback IPv4 candidate was discarded"


async def test_resolve_host_mdns_fails_dns_fallback_still_works() -> None:
    """A failing mDNS answer must not block the bare-hostname DNS fallback.

    mDNS returns no addresses (and finishes within the grace window); the
    stripped-.local DNS lookup succeeds with an IPv4 answer. The resolver must
    return that IPv4 answer after the mDNS grace elapses.
    """
    loop = asyncio.get_running_loop()

    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.return_value = []  # mDNS yields nothing

    async def slow_mdns_request(
        self: object, zc: object, *args: Any, **kwargs: Any
    ) -> bool:
        await asyncio.sleep(0.05)
        return False

    info.async_request = slow_mdns_request  # type: ignore[method-assign]

    async def getaddrinfo_fallback(host: str, *args: Any, **kwargs: Any) -> list[tuple]:
        if host == "example.local":
            msg = "Name or service not known"
            raise OSError(None, msg)
        if host == "example":
            await asyncio.sleep(0)
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "canon",
                    (str(TEST_IPv4), 6052),
                )
            ]
        msg = f"Unexpected host {host}"
        raise OSError(None, msg)

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", getaddrinfo_fallback),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert len(ret) == 1
    assert ret[0].family == socket.AF_INET
    assert ret[0].sockaddr.address == str(TEST_IPv4)


async def test_resolve_host_mdns_outlives_grace_dns_fallback_still_works() -> None:
    """An mDNS answer that outlives the grace must not block the DNS fallback.

    The bare-hostname DNS answer arrives first; the mDNS task does not finish
    within the bounded grace and is cancelled. The DNS answer must stand.
    """
    loop = asyncio.get_running_loop()

    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [[TEST_IPv6], [TEST_IPv4]]

    async def very_slow_mdns_request(
        self: object, zc: object, *args: Any, **kwargs: Any
    ) -> bool:
        await asyncio.sleep(0.05)
        return True

    info.async_request = very_slow_mdns_request  # type: ignore[method-assign]

    async def getaddrinfo_fallback(host: str, *args: Any, **kwargs: Any) -> list[tuple]:
        if host == "example.local":
            msg = "Name or service not known"
            raise OSError(None, msg)
        if host == "example":
            await asyncio.sleep(0)
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "canon",
                    (str(TEST_IPv4), 6052),
                )
            ]
        msg = f"Unexpected host {host}"
        raise OSError(None, msg)

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", getaddrinfo_fallback),
        patch.object(hr, "_MDNS_SETTLE_GRACE", 0.0),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert len(ret) == 1
    assert ret[0].family == socket.AF_INET
    assert ret[0].sockaddr.address == str(TEST_IPv4)


async def test_resolve_host_mdns_raises_dns_fallback_still_works() -> None:
    """An mDNS error must not block the bare-hostname DNS fallback.

    The mDNS task raises (after the DNS answer already arrived and the grace
    wait started); the resolver must still return the DNS answer.
    """
    loop = asyncio.get_running_loop()

    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.return_value = []

    async def raising_mdns_request(
        self: object, zc: object, *args: Any, **kwargs: Any
    ) -> bool:
        await asyncio.sleep(0.05)
        msg = "mDNS failed"
        raise OSError(None, msg)

    info.async_request = raising_mdns_request  # type: ignore[method-assign]

    async def getaddrinfo_fallback(host: str, *args: Any, **kwargs: Any) -> list[tuple]:
        if host == "example.local":
            msg = "Name or service not known"
            raise OSError(None, msg)
        if host == "example":
            await asyncio.sleep(0)
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "canon",
                    (str(TEST_IPv4), 6052),
                )
            ]
        msg = f"Unexpected host {host}"
        raise OSError(None, msg)

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", getaddrinfo_fallback),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    assert len(ret) == 1
    assert ret[0].family == socket.AF_INET
    assert ret[0].sockaddr.address == str(TEST_IPv4)


async def test_resolve_host_grace_does_not_block_other_hosts() -> None:
    """A host's mDNS grace must not block another host's late DNS answer."""

    def v4(addr: str) -> hr.AddrInfo:
        return hr.AddrInfo(
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
            sockaddr=hr.IPv4Sockaddr(address=addr, port=6052),
        )

    async def mock_zeroconf(
        aiozc: object, short_host: str, port: int, *, timeout: float
    ) -> list[hr.AddrInfo]:
        # "a" mDNS is slow (outlives the resolve timeout); "b" mDNS never answers.
        await asyncio.sleep(1.0 if short_host == "a" else 100.0)
        return []

    async def mock_getaddrinfo(host: str, port: int) -> list[hr.AddrInfo]:
        if host.startswith("a"):
            await asyncio.sleep(0)
            return [v4("10.0.0.1")]
        if host.startswith("b"):
            await asyncio.sleep(0.02)  # late answer, must not be dropped
            return [v4("10.0.0.2")]
        msg = "Name or service not known"
        raise OSError(None, msg)

    with (
        patch(
            "aioesphomeapi.host_resolver._async_resolve_short_host_zeroconf",
            side_effect=mock_zeroconf,
        ),
        patch(
            "aioesphomeapi.host_resolver._async_resolve_host_getaddrinfo",
            side_effect=mock_getaddrinfo,
        ),
    ):
        ret = await hr.async_resolve_host(["a.local", "b.local"], 6052, timeout=0.1)

    addresses = {a.sockaddr.address for a in ret}
    assert "10.0.0.1" in addresses  # a's DNS answer
    assert "10.0.0.2" in addresses  # b's late DNS answer survived a's mDNS grace


async def test_resolve_host_bare_name_does_not_grace_mdns() -> None:
    """A bare (non-.local) hostname must not wait out an mDNS grace."""
    loop = asyncio.get_running_loop()

    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [[TEST_IPv6], [TEST_IPv4]]

    completed = False

    async def slow_mdns_request(
        self: object, zc: object, *args: Any, **kwargs: Any
    ) -> bool:
        nonlocal completed
        await asyncio.sleep(0.05)
        completed = True
        return True

    info.async_request = slow_mdns_request  # type: ignore[method-assign]

    async def getaddrinfo_ipv4(host: str, *args: Any, **kwargs: Any) -> list[tuple]:
        if host == "printer":
            await asyncio.sleep(0)
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "canon",
                    (str(TEST_IPv4), 6052),
                )
            ]
        msg = f"Unexpected host {host}"
        raise OSError(None, msg)

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", getaddrinfo_ipv4),
    ):
        ret = await hr.async_resolve_host(["printer"], 6052)

    assert len(ret) == 1
    assert ret[0].family == socket.AF_INET
    assert ret[0].sockaddr.address == str(TEST_IPv4)
    # The mDNS task was cancelled, not given a grace period, so it never finished.
    assert completed is False


async def test_resolve_host_dual_stack_dns_does_not_wait_out_mdns_grace() -> None:
    """A dual-stack DNS answer must not wait out the mDNS grace.

    When the bare-hostname DNS fallback already returns both IPv4 and IPv6,
    the pending mDNS task cannot add a missing address family, so the resolver
    must return immediately (cancelling mDNS) rather than sitting out the
    full ``_MDNS_SETTLE_GRACE``.
    """
    loop = asyncio.get_running_loop()

    info = MagicMock(auto_spec=AsyncServiceInfo)
    info.load_from_cache = Mock(return_value=False)
    info.ip_addresses_by_version.side_effect = [[TEST_IPv6], [TEST_IPv4]]

    mdns_completed = False

    async def slow_mdns_request(
        self: object, zc: object, *args: Any, **kwargs: Any
    ) -> bool:
        nonlocal mdns_completed
        await asyncio.sleep(0.05)
        mdns_completed = True
        return True

    info.async_request = slow_mdns_request  # type: ignore[method-assign]

    async def getaddrinfo_dual_stack(
        host: str, *args: Any, **kwargs: Any
    ) -> list[tuple]:
        if host == "example.local":
            msg = "Name or service not known"
            raise OSError(None, msg)
        if host == "example":
            await asyncio.sleep(0)
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "canon",
                    (str(TEST_IPv4), 6052),
                ),
                (
                    socket.AF_INET6,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "canon",
                    (str(TEST_IPv6), 6052, 0, 0),
                ),
            ]
        msg = f"Unexpected host {host}"
        raise OSError(None, msg)

    with (
        patch("zeroconf.asyncio.AsyncServiceInfo", return_value=info),
        patch.object(loop, "getaddrinfo", getaddrinfo_dual_stack),
    ):
        ret = await hr.async_resolve_host(["example.local"], 6052)

    families = {a.family for a in ret}
    assert socket.AF_INET in families
    assert socket.AF_INET6 in families
    # The mDNS task was cancelled, not given a grace period, so it never finished.
    assert mdns_completed is False
