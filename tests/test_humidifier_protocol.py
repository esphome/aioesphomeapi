from __future__ import annotations

import math
from unittest.mock import MagicMock

import pytest

from aioesphomeapi.api_pb2 import (
    HumidifierCommandRequest,
    HumidifierStateResponse,
    ListEntitiesHumidifierResponse,
)
from aioesphomeapi.core import MESSAGE_TYPE_TO_PROTO
from aioesphomeapi.model import COMPONENT_TYPE_TO_INFO, HumidifierInfo, HumidifierState
from aioesphomeapi.model_conversions import (
    LIST_ENTITIES_SERVICES_RESPONSE_TYPES,
    STATE_TYPE_TO_INFO_TYPE,
    SUBSCRIBE_STATES_RESPONSE_TYPES,
)


@pytest.mark.asyncio
async def test_humidifier_command_sends_partial_updates(auth_client) -> None:
    """Zero and empty values are explicit fields, not omitted as unknown."""
    send = auth_client._connection.send_message = MagicMock()
    auth_client.humidifier_command(
        12, on=False, target_humidity=0.0, mode="", device_id=3
    )
    send.assert_called_once_with(
        HumidifierCommandRequest(
            key=12,
            device_id=3,
            has_state=True,
            state=False,
            has_target_humidity=True,
            target_humidity=0.0,
            has_mode=True,
            mode="",
        )
    )

    send.reset_mock()
    auth_client.humidifier_command(12, on=True)
    send.assert_called_once_with(
        HumidifierCommandRequest(key=12, has_state=True, state=True)
    )


def test_humidifier_info_conversion_preserves_modes_and_range() -> None:
    info = LIST_ENTITIES_SERVICES_RESPONSE_TYPES[
        ListEntitiesHumidifierResponse
    ].from_pb(
        ListEntitiesHumidifierResponse(
            key=2,
            device_id=7,
            device_class="humidifier",
            min_humidity=30,
            max_humidity=70,
            humidity_step=2.5,
            supported_modes=["auto", "sleep"],
            supports_active=True,
        )
    )
    assert isinstance(info, HumidifierInfo)
    assert info.device_class == "humidifier"
    assert info.min_humidity == 30
    assert info.max_humidity == 70
    assert info.humidity_step == 2.5
    assert info.supported_modes == ["auto", "sleep"]
    assert info.supports_active is True


def test_humidifier_info_activity_unsupported_by_default() -> None:
    info = HumidifierInfo.from_pb(ListEntitiesHumidifierResponse())
    assert info.supports_active is False


def test_humidifier_state_conversion_preserves_unknown_values() -> None:
    state = SUBSCRIBE_STATES_RESPONSE_TYPES[HumidifierStateResponse].from_pb(
        HumidifierStateResponse(
            key=2,
            device_id=7,
            current_humidity=float("nan"),
            target_humidity=float("nan"),
            mode="",
            missing_state=True,
        )
    )
    assert isinstance(state, HumidifierState)
    assert state.state is False
    assert math.isnan(state.current_humidity)
    assert math.isnan(state.target_humidity)
    assert state.mode == ""
    assert state.missing_state is True
    assert state.device_id == 7


def test_humidifier_state_conversion_preserves_populated_values() -> None:
    state = SUBSCRIBE_STATES_RESPONSE_TYPES[HumidifierStateResponse].from_pb(
        HumidifierStateResponse(
            key=2,
            device_id=7,
            state=True,
            current_humidity=45.5,
            target_humidity=50.0,
            mode="auto",
            active=True,
            missing_state=False,
        )
    )
    assert isinstance(state, HumidifierState)
    assert state.state is True
    assert state.current_humidity == 45.5
    assert state.target_humidity == 50.0
    assert state.mode == "auto"
    assert state.active is True
    assert state.missing_state is False
    assert state.device_id == 7


def test_humidifier_wire_message_ids() -> None:
    assert MESSAGE_TYPE_TO_PROTO[167] is ListEntitiesHumidifierResponse
    assert MESSAGE_TYPE_TO_PROTO[168] is HumidifierStateResponse
    assert MESSAGE_TYPE_TO_PROTO[169] is HumidifierCommandRequest


def test_humidifier_type_mappings() -> None:
    assert COMPONENT_TYPE_TO_INFO["humidifier"] is HumidifierInfo
    assert STATE_TYPE_TO_INFO_TYPE[HumidifierState] is HumidifierInfo


def test_humidifier_range_wire_conversion() -> None:
    raw = ListEntitiesHumidifierResponse(
        min_humidity=30, max_humidity=70, humidity_step=2.5
    ).SerializeToString()
    info = HumidifierInfo.from_pb(ListEntitiesHumidifierResponse.FromString(raw))
    assert (info.min_humidity, info.max_humidity, info.humidity_step) == (
        30,
        70,
        2.5,
    )
    assert HumidifierInfo.from_pb(ListEntitiesHumidifierResponse()).humidity_step == 0
