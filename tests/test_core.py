from __future__ import annotations

import base64

import pytest

import aioesphomeapi
from aioesphomeapi.api_pb2 import (  # type: ignore[attr-defined]
    CrashReportRequest,
    CrashReportResponse,
    DeviceWizardRequest,
    DeviceWizardResponse,
    GetYamlRequest,
    GetYamlResponse,
    SendspinPairingTokenRequest,
    SendspinPairingTokenResponse,
    SubscribeUpdateChecksRequest,
    UpdateCheckRequest,
    UpdateCheckResultRequest,
    WizardInputSetRequest,
)
from aioesphomeapi.core import (
    MESSAGE_TYPE_TO_PROTO,
    ZERO_NOISE_PSK,
    InvalidWizardError,
    UnsupportedWizardVersionError,
    wifi_mac_to_bluetooth_mac,
)


def test_zero_noise_psk_is_all_zero_bytes():
    """Test that ZERO_NOISE_PSK decodes to exactly 32 zero bytes."""
    assert base64.b64decode(ZERO_NOISE_PSK) == bytes(32)


def test_order_and_no_missing_numbers_in_message_type_to_proto():
    """Test that MESSAGE_TYPE_TO_PROTO has no missing numbers."""
    for idx, k in enumerate(MESSAGE_TYPE_TO_PROTO):
        assert idx + 1 == k


def test_device_wizard_message_ids() -> None:
    """The wizard messages map to their wire message ids."""
    assert MESSAGE_TYPE_TO_PROTO[156] is DeviceWizardRequest
    assert MESSAGE_TYPE_TO_PROTO[157] is DeviceWizardResponse
    assert MESSAGE_TYPE_TO_PROTO[158] is WizardInputSetRequest


def test_sendspin_pairing_token_message_ids() -> None:
    """The Sendspin pairing token messages map to their wire message ids."""
    assert MESSAGE_TYPE_TO_PROTO[159] is SendspinPairingTokenRequest
    assert MESSAGE_TYPE_TO_PROTO[160] is SendspinPairingTokenResponse


def test_get_yaml_message_ids() -> None:
    """The store_yaml messages map to their wire message ids."""
    assert MESSAGE_TYPE_TO_PROTO[161] is GetYamlRequest
    assert MESSAGE_TYPE_TO_PROTO[162] is GetYamlResponse


def test_crash_report_message_ids() -> None:
    """The crash report messages map to their wire message ids."""
    assert MESSAGE_TYPE_TO_PROTO[163] is CrashReportRequest
    assert MESSAGE_TYPE_TO_PROTO[164] is CrashReportResponse


def test_update_check_message_ids() -> None:
    """The update check messages map to their wire message ids."""
    assert MESSAGE_TYPE_TO_PROTO[165] is SubscribeUpdateChecksRequest
    assert MESSAGE_TYPE_TO_PROTO[166] is UpdateCheckRequest
    assert MESSAGE_TYPE_TO_PROTO[167] is UpdateCheckResultRequest


def test_unsupported_wizard_version_error_is_exported() -> None:
    """The wizard version error is reachable from the package root."""
    assert aioesphomeapi.UnsupportedWizardVersionError is UnsupportedWizardVersionError
    assert aioesphomeapi.InvalidWizardError is InvalidWizardError


def test_wifi_mac_to_bluetooth_mac():
    """Test converting WiFi MAC address to Bluetooth MAC address."""
    # Test with uppercase MAC without colons
    assert wifi_mac_to_bluetooth_mac("AABBCCDDEEFF") == "AA:BB:CC:DD:EE:01"

    # Test with lowercase MAC with colons
    assert wifi_mac_to_bluetooth_mac("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:DD:EE:01"

    # Test with uppercase MAC with colons
    assert wifi_mac_to_bluetooth_mac("AA:BB:CC:DD:EE:FF") == "AA:BB:CC:DD:EE:01"

    # Test with mixed case
    assert wifi_mac_to_bluetooth_mac("Aa:Bb:Cc:Dd:Ee:Ff") == "AA:BB:CC:DD:EE:01"

    # Test rollover (FE + 2 = 00, wraps around)
    assert wifi_mac_to_bluetooth_mac("AA:BB:CC:DD:EE:FE") == "AA:BB:CC:DD:EE:00"

    # Test edge case with FF (FF + 2 = 01, wraps around)
    assert wifi_mac_to_bluetooth_mac("AA:BB:CC:DD:EE:FF") == "AA:BB:CC:DD:EE:01"

    # Test with 00
    assert wifi_mac_to_bluetooth_mac("AA:BB:CC:DD:EE:00") == "AA:BB:CC:DD:EE:02"

    # Test with FD (FD + 2 = FF)
    assert wifi_mac_to_bluetooth_mac("AA:BB:CC:DD:EE:FD") == "AA:BB:CC:DD:EE:FF"


def test_wifi_mac_to_bluetooth_mac_invalid():
    """Test wifi_mac_to_bluetooth_mac with invalid inputs."""
    # Test with invalid length
    with pytest.raises(ValueError, match="Invalid MAC address format"):
        wifi_mac_to_bluetooth_mac("AA:BB:CC:DD:EE")

    # Test with invalid characters
    with pytest.raises(ValueError, match="Invalid MAC address format"):
        wifi_mac_to_bluetooth_mac("GG:BB:CC:DD:EE:FF")

    # Test with completely invalid input
    with pytest.raises(ValueError, match="Invalid MAC address format"):
        wifi_mac_to_bluetooth_mac("not a mac address")
