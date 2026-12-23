# pylint: disable=unidiomatic-typecheck
from __future__ import annotations

import asyncio
from functools import partial
import logging
from operator import attrgetter
from typing import TYPE_CHECKING, Any, Literal, Protocol, cast, overload

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Coroutine
    import socket

    from google.protobuf import message

from .api_pb2 import (  # type: ignore[attr-defined]
    AlarmControlPanelCommandRequest,
    BluetoothConnectionsFreeResponse,
    BluetoothDeviceClearCacheResponse,
    BluetoothDeviceConnectionResponse,
    BluetoothDevicePairingResponse,
    BluetoothDeviceRequest,
    BluetoothDeviceUnpairingResponse,
    BluetoothGATTErrorResponse,
    BluetoothGATTGetServicesDoneResponse,
    BluetoothGATTGetServicesRequest,
    BluetoothGATTGetServicesResponse,
    BluetoothGATTNotifyDataResponse,
    BluetoothGATTNotifyRequest,
    BluetoothGATTNotifyResponse,
    BluetoothGATTReadDescriptorRequest,
    BluetoothGATTReadRequest,
    BluetoothGATTReadResponse,
    BluetoothGATTWriteDescriptorRequest,
    BluetoothGATTWriteRequest,
    BluetoothGATTWriteResponse,
    BluetoothLEAdvertisementResponse,
    BluetoothLERawAdvertisementsResponse,
    BluetoothReadRSSIRequest,
    BluetoothReadRSSIResponse,
    BluetoothScannerSetModeRequest,
    BluetoothScannerStateResponse,
    BluetoothSetConnectionParamsRequest,
    BluetoothSetConnectionParamsResponse,
    ButtonCommandRequest,
    CameraImageRequest,
    CameraImageResponse,
    ClimateCommandRequest,
    CoverCommandRequest,
    CrashReportRequest,
    CrashReportResponse,
    DateCommandRequest,
    DateTimeCommandRequest,
    DeviceCapabilitiesRequest,
    DeviceCapabilitiesResponse,
    DeviceInfoRequest,
    DeviceInfoResponse,
    DeviceWizardRequest,
    DeviceWizardResponse,
    ExecuteServiceArgument,
    ExecuteServiceRequest,
    ExecuteServiceResponse,
    FanCommandRequest,
    GetYamlRequest,
    GetYamlResponse,
    HomeassistantActionRequest,
    HomeassistantActionResponse,
    HomeAssistantStateResponse,
    InfraredRFReceiveEvent,
    InfraredRFTransmitRawTimingsRequest,
    LightCommandRequest,
    ListEntitiesDoneResponse,
    ListEntitiesRequest,
    ListEntitiesServicesResponse,
    LockCommandRequest,
    MediaPlayerCommandRequest,
    NoiseEncryptionSetKeyRequest,
    NoiseEncryptionSetKeyResponse,
    NumberCommandRequest,
    SelectCommandRequest,
    SendspinPairingTokenRequest,
    SendspinPairingTokenResponse,
    SerialProxyConfigureRequest,
    SerialProxyDataReceived,
    SerialProxyGetModemPinsRequest,
    SerialProxyGetModemPinsResponse,
    SerialProxyIdentity,
    SerialProxyRequest,
    SerialProxyRequestResponse,
    SerialProxySetModemPinsRequest,
    SerialProxySetModeRequest,
    SerialProxyWriteRequest,
    SirenCommandRequest,
    SubscribeBluetoothConnectionsFreeRequest,
    SubscribeBluetoothLEAdvertisementsRequest,
    SubscribeHomeassistantServicesRequest,
    SubscribeHomeAssistantStateResponse,
    SubscribeHomeAssistantStatesRequest,
    SubscribeLogsRequest,
    SubscribeLogsResponse,
    SubscribeSerialProxyIdentityRequest,
    SubscribeStatesRequest,
    SubscribeVoiceAssistantRequest,
    SwitchCommandRequest,
    TextCommandRequest,
    TimeCommandRequest,
    UnsubscribeBluetoothLEAdvertisementsRequest,
    UpdateCheckRequest,
    UpdateCheckResultRequest,
    UpdateCommandRequest,
    UpdateStateResponse,
    ValveCommandRequest,
    VoiceAssistantAnnounceFinished,
    VoiceAssistantAnnounceRequest,
    VoiceAssistantAudio,
    VoiceAssistantConfigurationRequest,
    VoiceAssistantConfigurationResponse,
    VoiceAssistantEventData,
    VoiceAssistantEventResponse,
    VoiceAssistantExternalWakeWord,
    VoiceAssistantRequest,
    VoiceAssistantResponse,
    VoiceAssistantSetConfiguration,
    VoiceAssistantTimerEventResponse,
    WaterHeaterCommandRequest,
    WizardInputSetRequest,
    ZWaveProxyRequest,
    ZWaveProxyRequestResponse,
)
from .client_base import (
    APIClientBase,
    on_bluetooth_connections_free_response,
    on_bluetooth_device_connection_response,
    on_bluetooth_gatt_notify_data_response,
    on_bluetooth_handle_message,
    on_bluetooth_le_advertising_response,
    on_bluetooth_message_types,
    on_bluetooth_scanner_state_response,
    on_home_assistant_action_request,
    on_infrared_rf_receive_event,
    on_serial_proxy_data_received,
    on_serial_proxy_identity,
    on_state_msg,
    on_subscribe_home_assistant_state_response,
    on_zwave_proxy_request_message,
)
from .connection import APIConnection, ConnectionParams, handle_timeout  # noqa: F401
from .core import (
    APIConnectionError,
    BluetoothConnectionDroppedError,
    BluetoothConnectionParamsAPIError,
    BluetoothGATTAPIError,
    BluetoothReadRSSIAPIError,
    TimeoutAPIError,
    to_human_readable_address,
    to_human_readable_gatt_error,
)
from .ir_rf_pacing import IrRfTransmitPacing
from .model import (
    AlarmControlPanelCommand,
    APIVersion,
    BluetoothDeviceClearCache,
    BluetoothDevicePairing,
    BluetoothDeviceRequestType,
    BluetoothDeviceUnpairing,
    BluetoothGATTError,
    BluetoothGATTServices,
    BluetoothLEAdvertisement,
    BluetoothProxyCapabilities as BluetoothProxyCapabilitiesModel,
    BluetoothProxyFeature,
    BluetoothProxySubscriptionFlag,
    BluetoothScannerMode,
    BluetoothScannerStateResponse as BluetoothScannerStateResponseModel,
    ClientFeature,
    ClimateFanMode,
    ClimateMode,
    ClimatePreset,
    ClimateSwingMode,
    ConnectionClosedEvent,
    CrashReport as CrashReportModel,
    DeviceCapabilities as DeviceCapabilitiesModel,
    DeviceInfo,
    DeviceWizard as DeviceWizardModel,
    DisconnectReason,
    EntityInfo,
    EntityState,
    ESPHomeBluetoothGATTServices,
    ExecuteServiceResponse as ExecuteServiceResponseModel,
    FanDirection,
    FanSpeed,
    HomeassistantServiceCall,
    InfraredRFReceiveEvent as InfraredRFReceiveEventModel,
    LegacyCoverCommand,
    LockCommand,
    LogLevel,
    MediaPlayerCommand,
    NoiseEncryptionSetKeyResponse as NoiseEncryptionSetKeyResponseModel,
    RadioFrequencyModulation,
    SendspinPairingTokenResponse as SendspinPairingTokenResponseModel,
    SerialProxyDataReceived as SerialProxyDataReceivedModel,
    SerialProxyIdentity as SerialProxyIdentityModel,
    SerialProxyMode,
    SerialProxyModemPins,
    SerialProxyParity,
    SerialProxyRequestResponse as SerialProxyRequestResponseModel,
    SerialProxyRequestType,
    UpdateCommand,
    UpdateState,
    UserService,
    UserServiceArgType,
    VoiceAssistantAnnounceFinished as VoiceAssistantAnnounceFinishedModel,
    VoiceAssistantAudioData,
    VoiceAssistantAudioSettings as VoiceAssistantAudioSettingsModel,
    VoiceAssistantCapabilities as VoiceAssistantCapabilitiesModel,
    VoiceAssistantCommand,
    VoiceAssistantConfigurationResponse as VoiceAssistantConfigurationResponseModel,
    VoiceAssistantEventType,
    VoiceAssistantExternalWakeWord as VoiceAssistantExternalWakeWordModel,
    VoiceAssistantSubscriptionFlag,
    VoiceAssistantTimerEventType,
    VoiceAssistantWakeWordAudio,
    WaterHeaterCommandField,
    WaterHeaterStateFlag,
    ZWaveProxyCapabilities as ZWaveProxyCapabilitiesModel,
    ZWaveProxyRequest as ZWaveProxyRequestModel,
    ZWaveProxyRequestResponse as ZWaveProxyRequestResponseModel,
    ZWaveProxyRequestType,
    message_types_to_names,
)
from .model_conversions import (
    LIST_ENTITIES_SERVICES_RESPONSE_TYPES,
    SUBSCRIBE_STATES_RESPONSE_TYPES,
)
from .object_id import fill_missing_object_ids
from .update_manifest import (
    UpdateChecks,
    answer_update_check,
    log_unexpected_error,
    url_for_log,
)
from .util import create_eager_task

if TYPE_CHECKING:
    VoiceAssistantStartHandler = Callable[
        [str, int, VoiceAssistantAudioSettingsModel, str | None],
        Coroutine[Any, Any, int | None],
    ]
    # With wake_word_audio, handle_start also gets the detection that started the pipeline
    VoiceAssistantWakeWordStartHandler = Callable[
        [
            str,
            int,
            VoiceAssistantAudioSettingsModel,
            str | None,
            VoiceAssistantWakeWordAudio | None,
        ],
        Coroutine[Any, Any, int | None],
    ]

    class VoiceAssistantOptionalWakeWordStartHandler(Protocol):
        """A handle_start that works with and without wake_word_audio: the detection is optional."""

        def __call__(
            self,
            conversation_id: str,
            flags: int,
            audio_settings: VoiceAssistantAudioSettingsModel,
            wake_word_phrase: str | None,
            wake_word_audio: VoiceAssistantWakeWordAudio | None = None,
            /,
        ) -> Coroutine[Any, Any, int | None]: ...

    VoiceAssistantAudioHandler = Callable[
        [bytes, bytes | None], Coroutine[Any, Any, None]
    ]
    VoiceAssistantAnnounceFinishedHandler = Callable[
        [VoiceAssistantAnnounceFinishedModel], Coroutine[Any, Any, None]
    ]

_LOGGER = logging.getLogger(__name__)

DEFAULT_BLE_TIMEOUT = 30.0
DEFAULT_BLE_DISCONNECT_TIMEOUT = 20.0
DEFAULT_EXECUTE_SERVICE_TIMEOUT = 30.0

# BLE Core spec ranges for the LL_CONNECTION_UPDATE_IND parameters.
# Out-of-range values can be silently dropped by the controller or rejected
# by the peer with no useful error, so validate before round-tripping to the ESP.
CONN_INTERVAL_MIN = 6  # 7.5 ms in units of 1.25 ms
CONN_INTERVAL_MAX = 3200  # 4 s in units of 1.25 ms
CONN_LATENCY_MAX = 499
SUPERVISION_TIMEOUT_MIN = 10  # 100 ms in units of 10 ms
SUPERVISION_TIMEOUT_MAX = 3200  # 32 s in units of 10 ms


def _validate_connection_params(
    min_interval: int, max_interval: int, latency: int, timeout: int
) -> None:
    """Validate BLE LL_CONNECTION_UPDATE_IND parameters per the Core spec."""
    if not CONN_INTERVAL_MIN <= min_interval <= CONN_INTERVAL_MAX:
        msg = (
            f"min_interval must be between {CONN_INTERVAL_MIN} and "
            f"{CONN_INTERVAL_MAX} (units of 1.25 ms), got {min_interval}"
        )
        raise ValueError(msg)
    if not CONN_INTERVAL_MIN <= max_interval <= CONN_INTERVAL_MAX:
        msg = (
            f"max_interval must be between {CONN_INTERVAL_MIN} and "
            f"{CONN_INTERVAL_MAX} (units of 1.25 ms), got {max_interval}"
        )
        raise ValueError(msg)
    if max_interval < min_interval:
        msg = f"max_interval ({max_interval}) must be >= min_interval ({min_interval})"
        raise ValueError(msg)
    if not 0 <= latency <= CONN_LATENCY_MAX:
        msg = f"latency must be between 0 and {CONN_LATENCY_MAX}, got {latency}"
        raise ValueError(msg)
    if not SUPERVISION_TIMEOUT_MIN <= timeout <= SUPERVISION_TIMEOUT_MAX:
        msg = (
            f"timeout must be between {SUPERVISION_TIMEOUT_MIN} and "
            f"{SUPERVISION_TIMEOUT_MAX} (units of 10 ms), got {timeout}"
        )
        raise ValueError(msg)
    # Per BLE Core spec: connSupervisionTimeout > (1 + connPeripheralLatency)
    # * connIntervalMax * 2.  Converting units gives timeout * 4 >
    # (1 + latency) * max_interval (timeout in 10 ms, max_interval in 1.25 ms).
    if timeout * 4 <= (1 + latency) * max_interval:
        msg = (
            "Supervision timeout must satisfy "
            "timeout * 4 > (1 + latency) * max_interval "
            f"(got timeout={timeout}, latency={latency}, "
            f"max_interval={max_interval})"
        )
        raise ValueError(msg)


# API version 1.14+ may omit object_id to reduce protocol overhead
MIN_VERSION_OBJECT_ID_OPTIONAL = APIVersion(1, 14)

# API version 1.16+ acknowledges proxy subscribe and port configuration requests
MIN_VERSION_PROXY_ACK = APIVersion(1, 16)
# API version 1.18+ replies to each IR/RF transmit once the frame has left the device
MIN_VERSION_IR_RF_TRANSMIT_COMPLETE = APIVersion(1, 18)

WIZARD_INPUT_ENTITY_ID_MAX_LENGTH = 255
WIZARD_INPUT_VALUE_MAX_LENGTH = 4095


def _make_serial_proxy_configure_request(
    instance: int,
    baudrate: int,
    flow_control: bool,
    parity: SerialProxyParity,
    stop_bits: int,
    data_size: int,
) -> SerialProxyConfigureRequest:
    """Validate parameters and build a SerialProxyConfigureRequest."""
    if not 1 <= stop_bits <= 2:
        msg = f"stop_bits must be 1 or 2, got {stop_bits}"
        raise ValueError(msg)
    if not 5 <= data_size <= 8:
        msg = f"data_size must be 5-8, got {data_size}"
        raise ValueError(msg)
    return SerialProxyConfigureRequest(
        instance=instance,
        baudrate=baudrate,
        flow_control=flow_control,
        parity=parity,
        stop_bits=stop_bits,
        data_size=data_size,
    )


def _fill_object_ids_if_needed(
    api_version: APIVersion,
    entities: list[EntityInfo],
    device_info: DeviceInfo,
) -> list[EntityInfo]:
    """Fill in missing object_id values if API version supports omitting them."""
    if api_version >= MIN_VERSION_OBJECT_ID_OPTIONAL:
        return fill_missing_object_ids(entities, device_info)
    return entities


SUBSCRIBE_STATES_MSG_TYPES = (*SUBSCRIBE_STATES_RESPONSE_TYPES, CameraImageResponse)
# Update states get their own handler, so the other states pay nothing for the release notes
_STATE_MSG_TYPES_EXCEPT_UPDATE = tuple(
    msg_type
    for msg_type in SUBSCRIBE_STATES_MSG_TYPES
    if msg_type is not UpdateStateResponse
)


def _on_update_state_msg(
    on_state: Callable[[EntityState], None],
    checks: UpdateChecks,
    msg: UpdateStateResponse,
) -> None:
    """Fill the release notes of an update state from this client's check answer."""
    if not msg.release_summary:
        msg.release_summary = checks.summary(msg.key, msg.device_id, msg.latest_version)
    on_state(UpdateState.from_pb(msg))


LIST_ENTITIES_MSG_TYPES = (
    ListEntitiesDoneResponse,
    *LIST_ENTITIES_SERVICES_RESPONSE_TYPES,
)

USER_SERVICE_MAP_ARRAY = {
    UserServiceArgType.BOOL_ARRAY: "bool_array",
    UserServiceArgType.INT_ARRAY: "int_array",
    UserServiceArgType.FLOAT_ARRAY: "float_array",
    UserServiceArgType.STRING_ARRAY: "string_array",
}
USER_SERVICE_MAP_SINGLE = {
    # Int is a special case because it is handled
    # differently depending on the APIVersion
    UserServiceArgType.BOOL: "bool_",
    UserServiceArgType.FLOAT: "float_",
    UserServiceArgType.STRING: "string_",
}


ExecuteServiceDataType = dict[
    str, bool | int | float | str | list[bool] | list[int] | list[float] | list[str]
]


# pylint: disable=too-many-public-methods
class APIClient(APIClientBase):
    """The ESPHome API client.

    This class is the main entrypoint for interacting with the API.

    It is recommended to use this class in combination with the
    ReconnectLogic class to automatically reconnect to the device
    if the connection is lost.
    """

    async def connect(
        self,
        on_stop: Callable[[bool], Coroutine[Any, Any, None]] | None = None,
        login: bool = False,
        log_errors: bool = True,
    ) -> None:
        """Connect to the device."""
        await self.start_resolve_host(on_stop, log_errors=log_errors)
        await self.start_connection()
        await self.finish_connection(login)

    def _on_stop(
        self,
        on_stop: Callable[[bool], Coroutine[Any, Any, None]] | None,
        expected_disconnect: bool,
    ) -> None:
        # Hook into on_stop handler to clear connection when stopped
        connection = self._connection
        self._connection = None
        self._cached_device_info = None
        if (ir_rf := self._ir_rf) is not None:
            ir_rf.close()
            self._ir_rf = None
        if connection is not None:
            # Subscribers run before on_stop: create_eager_task starts the
            # on_stop coroutine synchronously, so reconnect machinery would
            # otherwise get to run first.
            self._fire_connection_closed_callbacks(
                ConnectionClosedEvent(
                    expected_disconnect=expected_disconnect,
                    reason=DisconnectReason.convert(connection.disconnect_reason),
                    error=connection.fatal_exception,
                )
            )
        if on_stop:
            self._create_background_task(on_stop(expected_disconnect))

    def _create_connection(
        self,
        on_stop: Callable[[bool], Coroutine[Any, Any, None]] | None,
        log_errors: bool,
    ) -> APIConnection:
        """Create the one connection this client may hold."""
        if self._connection is not None:
            msg = f"Already connected to {self.log_name}!"
            raise APIConnectionError(msg)
        self._update_checks = UpdateChecks()
        connection = self._connection = APIConnection(
            self._params,
            partial(self._on_stop, on_stop),
            self._debug_enabled,
            self.log_name,
            log_errors=log_errors,
        )
        self._answer_update_checks_on(connection)
        return connection

    async def start_resolve_host(
        self,
        on_stop: Callable[[bool], Coroutine[Any, Any, None]] | None = None,
        log_errors: bool = True,
    ) -> None:
        """Start resolving the host."""
        connection = self._create_connection(on_stop, log_errors)
        await self._execute_connection_coro(connection.start_resolve_host())

    async def start_connection(self) -> None:
        """Start connecting to the device."""
        if TYPE_CHECKING:
            assert self._connection is not None
        await self._execute_connection_coro(self._connection.start_connection())
        # If we connected, we should set the log name now
        if self._connection.connected_address:
            self._set_log_name()

    def start_connection_from_socket(
        self,
        sock: socket.socket,
        on_stop: Callable[[bool], Coroutine[Any, Any, None]] | None = None,
        log_errors: bool = True,
    ) -> None:
        """Adopt an already-connected socket the device opened to us.

        Synchronous. Replaces start_resolve_host and start_connection; call
        finish_connection afterwards as usual. Owns the socket: it is closed
        when the client cannot take it.
        """
        try:
            connection = self._create_connection(on_stop, log_errors)
        except BaseException:
            sock.close()  # this method owns the socket, even on refusal
            raise
        try:
            connection.start_connection_from_socket(sock)
        except BaseException:
            # Match _execute_connection_coro: any failure, cancellation
            # included, must not leave a half-open connection cached
            self._connection = None
            raise
        self._set_log_name()

    async def finish_connection(
        self,
        login: bool = False,
    ) -> None:
        """Finish connecting to the device."""
        if TYPE_CHECKING:
            assert self._connection is not None
        await self._execute_connection_coro(
            self._connection.finish_connection(login=login)
        )
        if received_name := self._connection.received_name:
            self._set_name_from_device(received_name)

    async def _execute_connection_coro(self, coro: Awaitable[None]) -> None:
        """Execute a coroutine and reset the _connection if it fails."""
        try:
            await coro
        except (Exception, asyncio.CancelledError):  # pylint: disable=broad-except
            self._connection = None
            raise

    async def disconnect(self, force: bool = False) -> None:
        if self._connection is None:
            return
        if force:
            self._connection.force_disconnect()
        else:
            await self._connection.disconnect()

    def force_disconnect(self) -> None:
        """Drop the connection synchronously; safe to call with none open."""
        if self._connection is not None:
            self._connection.force_disconnect()

    def send_keepalive_now(self) -> bool:
        """Send the keepalive ping now, also while a pong is pending. True if sent."""
        if self._connection is None:
            return False
        return self._connection.send_keepalive_now()

    @property
    def cached_device_has_deep_sleep(self) -> bool | None:
        """has_deep_sleep from this session's cached device_info, or None if not fetched."""
        if (info := self._cached_device_info) is None:
            return None
        return info.has_deep_sleep

    async def device_info(self) -> DeviceInfo:
        resp = await self._get_connection().send_message_await_response(
            DeviceInfoRequest(), DeviceInfoResponse
        )
        info = DeviceInfo.from_pb(resp)
        self._set_name_from_device(info.name)
        self._cached_device_info = info
        return info

    async def device_capabilities(self) -> DeviceCapabilitiesModel:
        resp = await self._get_connection().send_message_await_response(
            DeviceCapabilitiesRequest(), DeviceCapabilitiesResponse
        )
        return DeviceCapabilitiesModel.from_pb(resp)

    async def device_capabilities_compat(
        self, device_info: DeviceInfo
    ) -> DeviceCapabilitiesModel:
        """Fetch capabilities, synthesising them from device_info below API 1.15."""
        api_version = self.api_version
        if api_version is None or api_version >= APIVersion(1, 15):
            # Without a device version there is no way to interpret device_info,
            # so defer to the RPC and let it raise the usual not-connected error
            # rather than guessing a version and mistranslating the flags.
            return await self.device_capabilities()
        return DeviceCapabilitiesModel(  # type: ignore[call-arg]
            bluetooth_proxy=BluetoothProxyCapabilitiesModel(  # type: ignore[call-arg]
                feature_flags=device_info.bluetooth_proxy_feature_flags_compat(
                    api_version
                ),
                mac_address=device_info.bluetooth_mac_address,
            ),
            voice_assistant=VoiceAssistantCapabilitiesModel(  # type: ignore[call-arg]
                feature_flags=device_info.voice_assistant_feature_flags_compat(
                    api_version
                )
            ),
            zwave_proxy=ZWaveProxyCapabilitiesModel(  # type: ignore[call-arg]
                feature_flags=device_info.zwave_proxy_feature_flags_compat(api_version),
                home_id=device_info.zwave_home_id,
            ),
            serial_proxies=device_info.serial_proxies,
        )

    async def device_wizard(self) -> DeviceWizardModel:
        """Fetch the onboarding wizard.

        Only call when DeviceCapabilities.wizard.configured is set: a device
        without a wizard never answers, so the request raises TimeoutAPIError.
        Raises UnsupportedWizardVersionError when the wizard's format is newer
        than this client understands; the wizard must not be used then.
        """
        resp = await self._get_connection().send_message_await_response(
            DeviceWizardRequest(), DeviceWizardResponse
        )
        return DeviceWizardModel.from_compressed_json(resp.data)

    async def crash_report(self) -> CrashReportModel:
        """Fetch and clear the crash report; call only when crash_report has PRESENT."""
        resp = await self._get_connection().send_message_await_response(
            CrashReportRequest(), CrashReportResponse
        )
        return CrashReportModel.from_pb(resp)

    async def get_yaml(self, timeout: float = 60.0) -> bytes:
        """Fetch the YAML stored by store_yaml as the zstd compressed blob.

        Only call when DeviceCapabilities.store_yaml.supported is set: a device
        without it never answers, so the request raises TimeoutAPIError.
        The timeout covers the whole transfer.
        """
        msgs: list[
            GetYamlResponse
        ] = await self._get_connection().send_messages_await_response_complex(
            (GetYamlRequest(),),
            None,
            attrgetter("done"),
            (GetYamlResponse,),
            timeout,
        )
        return b"".join(msg.data for msg in msgs)

    def wizard_input_set(self, key: int, entity_id: str | list[str]) -> None:
        """Set the Home Assistant entity id of the wizard input with the given key.

        A list or a comma separated string sets a multiple input; use
        WizardInputField.join_entity_ids to check against the input's limits.
        The device keeps it in RAM only, so the caller stores the choices and sends
        every input after each connect, before subscribe_home_assistant_states.
        Raises ValueError for a key outside uint32 or an entity id the device would ignore.
        """
        if not 0 <= key <= 0xFFFFFFFF:
            msg = f"Invalid wizard input key: {key!r}"
            raise ValueError(msg)
        if isinstance(entity_id, str):
            value = entity_id
        elif any("," in one for one in entity_id):
            msg = f"Invalid wizard input entity_id: {entity_id!r}"
            raise ValueError(msg)
        else:
            value = ",".join(entity_id)
        if len(value.encode()) > WIZARD_INPUT_VALUE_MAX_LENGTH or any(
            "." not in one or len(one.encode()) > WIZARD_INPUT_ENTITY_ID_MAX_LENGTH
            for one in value.split(",")
        ):
            msg = f"Invalid wizard input entity_id: {entity_id!r}"
            raise ValueError(msg)
        self._get_connection().send_message(
            WizardInputSetRequest(key=key, entity_id=value)
        )

    async def sendspin_pairing_token(self) -> SendspinPairingTokenResponseModel:
        """Fetch the token a Sendspin server uses to pair with the device.

        Only call when DeviceCapabilities.sendspin.feature_flags has
        SendspinFeature.PAIRING_TOKEN: other devices never answer, so the request
        raises TimeoutAPIError. The token is a long-lived secret; never log it.
        """
        resp = await self._get_connection().send_message_await_response(
            SendspinPairingTokenRequest(), SendspinPairingTokenResponse
        )
        return SendspinPairingTokenResponseModel.from_pb(resp)

    async def list_entities_services(
        self,
    ) -> tuple[list[EntityInfo], list[UserService]]:
        # If device_info is not cached, use combined call for efficiency
        # (sends both requests in a single packet)
        if (device_info := self._cached_device_info) is None:
            _, ents, svcs = await self.device_info_and_list_entities()
            return ents, svcs
        msgs = await self._get_connection().send_messages_await_response_complex(
            (ListEntitiesRequest(),),
            lambda msg: type(msg) is not ListEntitiesDoneResponse,
            lambda msg: type(msg) is ListEntitiesDoneResponse,
            LIST_ENTITIES_MSG_TYPES,
            60,
        )
        entities: list[EntityInfo] = []
        services: list[UserService] = []
        response_types = LIST_ENTITIES_SERVICES_RESPONSE_TYPES
        for msg in msgs:
            msg_type = type(msg)
            if msg_type is ListEntitiesServicesResponse:
                services.append(UserService.from_pb(msg))
                continue
            if cls := response_types[msg_type]:
                entities.append(cls.from_pb(msg))
        # Fill in missing object_id values using cached device_info
        api_version = self.api_version
        if TYPE_CHECKING:
            assert api_version is not None
        return _fill_object_ids_if_needed(api_version, entities, device_info), services

    async def device_info_and_list_entities(
        self,
    ) -> tuple[DeviceInfo, list[EntityInfo], list[UserService]]:
        """Get device info and list entities in a single call.

        This method reduces connection latency by fetching device info
        and entity list in a single network packet.
        """
        # Define message types we expect to receive
        msg_types = (DeviceInfoResponse, *LIST_ENTITIES_MSG_TYPES)

        # Track whether we've received both required responses
        has_device_info = False
        has_entities_done = False

        def is_response(msg: message.Message) -> bool:
            nonlocal has_device_info, has_entities_done
            msg_type = type(msg)
            if msg_type is DeviceInfoResponse:
                has_device_info = True
            elif msg_type is ListEntitiesDoneResponse:
                has_entities_done = True
            return True

        def do_stop(msg: message.Message) -> bool:  # noqa: ARG001
            return has_device_info and has_entities_done

        msgs = await self._get_connection().send_messages_await_response_complex(
            (DeviceInfoRequest(), ListEntitiesRequest()),
            is_response,
            do_stop,
            msg_types,
            60,
        )

        # Process responses
        device_info: DeviceInfo | None = None
        entities: list[EntityInfo] = []
        services: list[UserService] = []
        response_types = LIST_ENTITIES_SERVICES_RESPONSE_TYPES

        for msg in msgs:
            msg_type = type(msg)
            if msg_type is DeviceInfoResponse:
                device_info = DeviceInfo.from_pb(msg)
                self._set_name_from_device(device_info.name)
            elif msg_type is ListEntitiesServicesResponse:
                services.append(UserService.from_pb(msg))
            elif cls := response_types.get(msg_type):
                entities.append(cls.from_pb(msg))

        api_version = self.api_version
        if TYPE_CHECKING:
            assert device_info is not None
            assert api_version is not None
        self._cached_device_info = device_info
        # Fill in missing object_id values for entities that don't have them
        return (
            device_info,
            _fill_object_ids_if_needed(api_version, entities, device_info),
            services,
        )

    def subscribe_states(self, on_state: Callable[[EntityState], None]) -> None:
        """Subscribe to state updates."""
        connection = self._get_connection()
        self._add_update_state_callback(connection, on_state)
        connection.send_message_callback_response(
            SubscribeStatesRequest(),
            partial(on_state_msg, on_state, {}),
            _STATE_MSG_TYPES_EXCEPT_UPDATE,
        )

    def subscribe_logs(
        self,
        on_log: Callable[[SubscribeLogsResponse], None],
        log_level: LogLevel | None = None,
        dump_config: bool | None = None,
    ) -> Callable[[], None]:
        """Subscribe to logs.

        Returns a callable that can be called to stop
        the callbacks. Calling the callable only
        stops the callbacks. The device will still
        send logs until the logging level is set to
        LogLevel.LOG_LEVEL_NONE.

        To stop the device sending logs completely, call
        with log_level=LogLevel.LOG_LEVEL_NONE, and call the returned
        callable to unsubscribe.
        """
        req = SubscribeLogsRequest()
        if log_level is not None:
            req.level = log_level
        if dump_config is not None:
            req.dump_config = dump_config
        return self._get_connection().send_message_callback_response(
            req, on_log, (SubscribeLogsResponse,)
        )

    def subscribe_service_calls(
        self, on_service_call: Callable[[HomeassistantServiceCall], None]
    ) -> None:
        self._get_connection().send_message_callback_response(
            SubscribeHomeassistantServicesRequest(),
            partial(on_home_assistant_action_request, on_service_call),
            (HomeassistantActionRequest,),
        )

    def subscribe_zwave_proxy_request(
        self,
        on_zwave_proxy_request: Callable[[ZWaveProxyRequestModel], None],
    ) -> Callable[[], None]:
        """Subscribe to Z-Wave Proxy Request messages."""
        return self._get_connection().add_message_callback(
            partial(
                on_zwave_proxy_request_message,
                on_zwave_proxy_request,
            ),
            (ZWaveProxyRequest,),
        )

    def subscribe_infrared_rf_receive(
        self,
        on_infrared_rf_receive: Callable[[InfraredRFReceiveEventModel], None],
    ) -> Callable[[], None]:
        """Subscribe to Infrared/RF Receive Event messages."""
        return self._get_connection().add_message_callback(
            partial(
                on_infrared_rf_receive_event,
                on_infrared_rf_receive,
            ),
            (InfraredRFReceiveEvent,),
        )

    def infrared_rf_transmit_raw_timings(
        self,
        key: int,
        carrier_frequency: int,
        timings: list[int],
        repeat_count: int = 1,
        device_id: int = 0,
    ) -> None:
        """Send an infrared/RF raw timings transmit request.

        Frames to one device go out one at a time; the next is sent once the
        device reports that the previous one has finished.
        """
        req = InfraredRFTransmitRawTimingsRequest()
        req.device_id = device_id
        req.key = key
        req.carrier_frequency = carrier_frequency
        req.repeat_count = repeat_count
        req.timings.extend(timings)
        self._send_ir_rf_transmit(req)

    def radio_frequency_transmit_raw_timings(
        self,
        key: int,
        frequency: int,
        timings: list[int],
        modulation: RadioFrequencyModulation = RadioFrequencyModulation.OOK,
        repeat_count: int = 1,
        device_id: int = 0,
    ) -> None:
        """Send a radio frequency raw timings transmit request.

        Frames to one device go out one at a time; the next is sent once the
        device reports that the previous one has finished.
        """
        req = InfraredRFTransmitRawTimingsRequest()
        req.device_id = device_id
        req.key = key
        req.carrier_frequency = frequency
        req.modulation = modulation
        req.repeat_count = repeat_count
        req.timings.extend(timings)
        self._send_ir_rf_transmit(req)

    def _send_ir_rf_transmit(self, req: InfraredRFTransmitRawTimingsRequest) -> None:
        if (ir_rf := self._ir_rf) is None:
            connection = self._get_connection()
            api_version = self.api_version
            supports_complete = True
            if (
                api_version is not None
                and api_version < MIN_VERSION_IR_RF_TRANSMIT_COMPLETE
            ):
                supports_complete = False
                # the pacing object lives as long as the connection, so this warns once per connection
                _LOGGER.warning(
                    "%s: firmware API %s.%s does not report when an IR/RF transmit "
                    "has finished, so frames are spaced by an estimate and a burst of "
                    "transmits can overwhelm the device; update to ESPHome 2026.10.0 "
                    "or newer",
                    self.log_name,
                    api_version.major,
                    api_version.minor,
                )
            ir_rf = self._ir_rf = IrRfTransmitPacing(
                connection, self._loop, supports_complete
            )
        ir_rf.send(req)

    def _supports_proxy_ack(self) -> bool:
        api_version = self.api_version
        return api_version is None or api_version >= MIN_VERSION_PROXY_ACK

    def serial_proxy_configure(
        self,
        instance: int,
        baudrate: int,
        *,
        flow_control: bool = False,
        parity: SerialProxyParity = SerialProxyParity.NONE,
        stop_bits: int = 1,
        data_size: int = 8,
    ) -> None:
        """Configure UART parameters for a serial proxy instance."""
        self._get_connection().send_message(
            _make_serial_proxy_configure_request(
                instance, baudrate, flow_control, parity, stop_bits, data_size
            )
        )

    async def serial_proxy_configure_await_response(
        self,
        instance: int,
        baudrate: int,
        *,
        flow_control: bool = False,
        parity: SerialProxyParity = SerialProxyParity.NONE,
        stop_bits: int = 1,
        data_size: int = 8,
        timeout: float = 10.0,
    ) -> SerialProxyRequestResponseModel | None:
        """Configure UART parameters and await the device acknowledgement.

        Returns None when the device is too old to acknowledge (API < 1.16);
        the request is still sent. A device that does not have the proxy
        component never answers and the call raises TimeoutAPIError; check
        the device capabilities before calling.
        """
        req = _make_serial_proxy_configure_request(
            instance, baudrate, flow_control, parity, stop_bits, data_size
        )
        if not self._supports_proxy_ack():
            self._get_connection().send_message(req)
            return None
        return await self._await_serial_proxy_response(
            req, instance, SerialProxyRequestType.CONFIGURE, timeout
        )

    def serial_proxy_set_mode(
        self,
        instance: int,
        mode: SerialProxyMode,
    ) -> None:
        """Set the mode for a serial proxy instance.

        The device only honours this from the currently subscribed client;
        subscribe to the instance first.
        """
        self._get_connection().send_message(
            SerialProxySetModeRequest(
                instance=instance,
                mode=mode,
            )
        )

    async def serial_proxy_set_mode_await_response(
        self,
        instance: int,
        mode: SerialProxyMode,
        timeout: float = 10.0,
    ) -> SerialProxyRequestResponseModel:
        """Set a serial proxy mode and await the device acknowledgement."""
        req = SerialProxySetModeRequest(instance=instance, mode=mode)
        return await self._await_serial_proxy_response(
            req, instance, SerialProxyRequestType.SET_MODE, timeout
        )

    def serial_proxy_write(
        self,
        instance: int,
        data: bytes,
    ) -> None:
        """Write data to a serial proxy instance."""
        self._get_connection().send_message(
            SerialProxyWriteRequest(
                instance=instance,
                data=data,
            )
        )

    def subscribe_serial_proxy_data(
        self,
        on_data: Callable[[SerialProxyDataReceivedModel], None],
    ) -> Callable[[], None]:
        """Subscribe to serial proxy data received messages."""
        return self._get_connection().add_message_callback(
            partial(
                on_serial_proxy_data_received,
                on_data,
            ),
            (SerialProxyDataReceived,),
        )

    def serial_proxy_set_modem_pins(
        self,
        instance: int,
        *,
        line_states: int = 0,
    ) -> None:
        """Set modem control pin states for a serial proxy instance."""
        self._get_connection().send_message(
            SerialProxySetModemPinsRequest(
                instance=instance,
                line_states=line_states,
            )
        )

    async def serial_proxy_set_modem_pins_await_response(
        self,
        instance: int,
        *,
        line_states: int = 0,
        timeout: float = 10.0,
    ) -> SerialProxyRequestResponseModel | None:
        """Set modem control pin states and await the device acknowledgement.

        Returns None when the device is too old to acknowledge (API < 1.16);
        the request is still sent. A device that does not have the proxy
        component never answers and the call raises TimeoutAPIError; check
        the device capabilities before calling.
        """
        req = SerialProxySetModemPinsRequest(instance=instance, line_states=line_states)
        if not self._supports_proxy_ack():
            self._get_connection().send_message(req)
            return None
        return await self._await_serial_proxy_response(
            req, instance, SerialProxyRequestType.SET_MODEM_PINS, timeout
        )

    async def serial_proxy_get_modem_pins(
        self,
        instance: int,
        timeout: float = 10.0,
    ) -> SerialProxyModemPins:
        """Get current modem control pin states for a serial proxy instance.

        line_states is only meaningful when status is SerialProxyStatus.OK.
        Devices below API 1.16 never set status, so it always reads OK there;
        an out-of-range instance times out on those devices instead.
        """
        resp = await self._await_serial_proxy_instance_response(
            SerialProxyGetModemPinsRequest(instance=instance),
            instance,
            SerialProxyGetModemPinsResponse,
            timeout,
        )
        return SerialProxyModemPins.from_pb(resp)

    def subscribe_serial_proxy_identity(
        self,
        on_identity: Callable[[SerialProxyIdentityModel], None],
    ) -> Callable[[], None]:
        """Subscribe to the identity of every serial proxy port.

        The device sends one message per port, then one whenever a port changes.
        A device below API 1.18 or without the proxy component never answers.
        The returned callable only detaches the local handler; there is no
        unsubscribe message.
        """
        return self._get_connection().send_message_callback_response(
            SubscribeSerialProxyIdentityRequest(),
            partial(
                on_serial_proxy_identity,
                on_identity,
            ),
            (SerialProxyIdentity,),
        )

    async def serial_proxy_get_identity(
        self,
        instance: int,
        timeout: float = 10.0,
    ) -> SerialProxyIdentityModel:
        """Read the identity of one serial proxy port.

        Subscribes as a side effect, so every subscriber on the connection sees
        the snapshot again. An unknown instance, a device below API 1.18, or a
        device without the proxy component never answers and the call times out.
        """
        resp = await self._await_serial_proxy_instance_response(
            SubscribeSerialProxyIdentityRequest(),
            instance,
            SerialProxyIdentity,
            timeout,
        )
        return SerialProxyIdentityModel.from_pb(resp)

    async def _await_serial_proxy_instance_response(
        self,
        req: message.Message,
        instance: int,
        msg_type: type[message.Message],
        timeout: float,
    ) -> message.Message:
        """Send a serial proxy message and await the reply for its instance."""

        def is_matching_response(msg: Any) -> bool:
            return bool(msg.instance == instance)

        [resp] = await self._get_connection().send_messages_await_response_complex(
            (req,),
            is_matching_response,
            is_matching_response,
            (msg_type,),
            timeout,
        )
        return resp

    def serial_proxy_subscribe(
        self,
        instance: int,
    ) -> None:
        """Subscribe to receive data from a serial proxy instance."""
        self._get_connection().send_message(
            SerialProxyRequest(
                instance=instance,
                type=SerialProxyRequestType.SUBSCRIBE,
            )
        )

    def serial_proxy_unsubscribe(
        self,
        instance: int,
    ) -> None:
        """Unsubscribe from a serial proxy instance."""
        self._get_connection().send_message(
            SerialProxyRequest(
                instance=instance,
                type=SerialProxyRequestType.UNSUBSCRIBE,
            )
        )

    async def _await_serial_proxy_response(
        self,
        req: message.Message,
        instance: int,
        response_type: SerialProxyRequestType,
        timeout: float,
    ) -> SerialProxyRequestResponseModel:
        """Send a serial proxy message and await its matching acknowledgement."""

        def is_matching_response(msg: SerialProxyRequestResponse) -> bool:
            return bool(msg.instance == instance and msg.type == response_type)

        [resp] = await self._get_connection().send_messages_await_response_complex(
            (req,),
            is_matching_response,
            is_matching_response,
            (SerialProxyRequestResponse,),
            timeout,
        )
        return SerialProxyRequestResponseModel.from_pb(resp)

    async def _send_serial_proxy_request_await_response(
        self,
        instance: int,
        request_type: SerialProxyRequestType,
        timeout: float = 10.0,
    ) -> SerialProxyRequestResponseModel | None:
        """Send a serial proxy request and await its matching response.

        Returns None when the device is too old to acknowledge (API < 1.16);
        the request is still sent. A device that does not have the proxy
        component never answers and the call raises TimeoutAPIError; check
        the device capabilities before calling.
        """
        req = SerialProxyRequest(instance=instance, type=request_type)
        if not self._supports_proxy_ack():
            self._get_connection().send_message(req)
            return None
        return await self._await_serial_proxy_response(
            req, instance, request_type, timeout
        )

    async def serial_proxy_subscribe_await_response(
        self,
        instance: int,
        timeout: float = 10.0,
    ) -> SerialProxyRequestResponseModel | None:
        """Subscribe and await confirmation from the serial proxy instance."""
        return await self._send_serial_proxy_request_await_response(
            instance, SerialProxyRequestType.SUBSCRIBE, timeout
        )

    async def serial_proxy_unsubscribe_await_response(
        self,
        instance: int,
        timeout: float = 10.0,
    ) -> SerialProxyRequestResponseModel | None:
        """Unsubscribe and await confirmation from the serial proxy instance."""
        return await self._send_serial_proxy_request_await_response(
            instance, SerialProxyRequestType.UNSUBSCRIBE, timeout
        )

    def zwave_proxy_subscribe(self) -> None:
        """Subscribe to receive frames from the Z-Wave proxy."""
        self._get_connection().send_message(
            ZWaveProxyRequest(type=ZWaveProxyRequestType.SUBSCRIBE)
        )

    def zwave_proxy_unsubscribe(self) -> None:
        """Unsubscribe from the Z-Wave proxy."""
        self._get_connection().send_message(
            ZWaveProxyRequest(type=ZWaveProxyRequestType.UNSUBSCRIBE)
        )

    async def _send_zwave_proxy_request_await_response(
        self,
        request_type: ZWaveProxyRequestType,
        timeout: float = 10.0,
    ) -> ZWaveProxyRequestResponseModel | None:
        """Send a Z-Wave proxy request and await its matching response.

        Returns None when the device is too old to acknowledge (API < 1.16);
        the request is still sent. A device that does not have the proxy
        component never answers and the call raises TimeoutAPIError; check
        the device capabilities before calling.
        """
        req = ZWaveProxyRequest(type=request_type)
        if not self._supports_proxy_ack():
            self._get_connection().send_message(req)
            return None

        def is_matching_response(msg: ZWaveProxyRequestResponse) -> bool:
            return bool(msg.type == request_type)

        [resp] = await self._get_connection().send_messages_await_response_complex(
            (req,),
            is_matching_response,
            is_matching_response,
            (ZWaveProxyRequestResponse,),
            timeout,
        )
        return ZWaveProxyRequestResponseModel.from_pb(resp)

    async def zwave_proxy_subscribe_await_response(
        self,
        timeout: float = 10.0,
    ) -> ZWaveProxyRequestResponseModel | None:
        """Subscribe and await confirmation from the Z-Wave proxy."""
        return await self._send_zwave_proxy_request_await_response(
            ZWaveProxyRequestType.SUBSCRIBE, timeout
        )

    async def zwave_proxy_unsubscribe_await_response(
        self,
        timeout: float = 10.0,
    ) -> ZWaveProxyRequestResponseModel | None:
        """Unsubscribe and await confirmation from the Z-Wave proxy."""
        return await self._send_zwave_proxy_request_await_response(
            ZWaveProxyRequestType.UNSUBSCRIBE, timeout
        )

    async def serial_proxy_flush(
        self,
        instance: int,
        timeout: float = 10.0,
    ) -> SerialProxyRequestResponseModel:
        """Flush the serial port and await confirmation."""
        # Flush has been acknowledged since the feature was introduced,
        # so it is not gated on MIN_VERSION_PROXY_ACK
        return await self._await_serial_proxy_response(
            SerialProxyRequest(instance=instance, type=SerialProxyRequestType.FLUSH),
            instance,
            SerialProxyRequestType.FLUSH,
            timeout,
        )

    async def _send_bluetooth_message_await_response(
        self,
        address: int,
        handle: int,
        request: message.Message,
        response_type: (
            type[
                BluetoothGATTNotifyResponse
                | BluetoothGATTReadResponse
                | BluetoothGATTWriteResponse
            ]
        ),
        timeout: float = 10.0,
    ) -> message.Message:
        message_filter = partial(on_bluetooth_handle_message, address, handle)
        msg_types = (response_type, BluetoothGATTErrorResponse)
        [resp] = await self._get_connection().send_messages_await_response_complex(
            (request,),
            message_filter,
            message_filter,
            (*msg_types, BluetoothDeviceConnectionResponse),
            timeout,
        )

        if type(resp) is BluetoothGATTErrorResponse:
            raise BluetoothGATTAPIError(BluetoothGATTError.from_pb(resp))

        self._raise_for_ble_connection_change(address, resp, msg_types)

        return resp

    def _unsub_bluetooth_advertisements(
        self, unsub_callback: Callable[[], None]
    ) -> None:
        """Unsubscribe Bluetooth advertisements if connected."""
        if self._connection is not None:
            unsub_callback()
            self._connection.send_message(UnsubscribeBluetoothLEAdvertisementsRequest())

    def subscribe_bluetooth_le_advertisements(
        self, on_bluetooth_le_advertisement: Callable[[BluetoothLEAdvertisement], None]
    ) -> Callable[[], None]:
        unsub_callback = self._get_connection().send_message_callback_response(
            SubscribeBluetoothLEAdvertisementsRequest(flags=0),
            partial(
                on_bluetooth_le_advertising_response,
                on_bluetooth_le_advertisement,
            ),
            (BluetoothLEAdvertisementResponse,),
        )
        return partial(self._unsub_bluetooth_advertisements, unsub_callback)

    def subscribe_bluetooth_le_raw_advertisements(
        self, on_advertisements: Callable[[BluetoothLERawAdvertisementsResponse], None]
    ) -> Callable[[], None]:
        unsub_callback = self._get_connection().send_message_callback_response(
            SubscribeBluetoothLEAdvertisementsRequest(
                flags=BluetoothProxySubscriptionFlag.RAW_ADVERTISEMENTS
            ),
            on_advertisements,
            (BluetoothLERawAdvertisementsResponse,),
        )
        return partial(self._unsub_bluetooth_advertisements, unsub_callback)

    def subscribe_bluetooth_connections_free(
        self,
        on_bluetooth_connections_free_update: Callable[[int, int, list[int]], None],
    ) -> Callable[[], None]:
        return self._get_connection().send_message_callback_response(
            SubscribeBluetoothConnectionsFreeRequest(),
            partial(
                on_bluetooth_connections_free_response,
                on_bluetooth_connections_free_update,
            ),
            (BluetoothConnectionsFreeResponse,),
        )

    def subscribe_bluetooth_scanner_state(
        self,
        on_bluetooth_scanner_state: Callable[
            [BluetoothScannerStateResponseModel], None
        ],
    ) -> Callable[[], None]:
        """Subscribe to Bluetooth scanner state updates."""
        return self._get_connection().add_message_callback(
            partial(
                on_bluetooth_scanner_state_response,
                on_bluetooth_scanner_state,
            ),
            (BluetoothScannerStateResponse,),
        )

    def bluetooth_scanner_set_mode(self, mode: BluetoothScannerMode) -> None:
        """Set the Bluetooth scanner mode."""
        self._get_connection().send_message(BluetoothScannerSetModeRequest(mode=mode))

    async def bluetooth_device_connect(  # noqa: C901  # pylint: disable=too-many-locals
        self,
        address: int,
        on_bluetooth_connection_state: Callable[[bool, int, int], None],
        timeout: float = DEFAULT_BLE_TIMEOUT,
        disconnect_timeout: float = DEFAULT_BLE_DISCONNECT_TIMEOUT,
        feature_flags: int = 0,
        has_cache: bool = False,
        address_type: int | None = None,
    ) -> Callable[[], None]:
        connect_future: asyncio.Future[None] = self._loop.create_future()

        if address_type is None:
            msg = (
                f"{self.log_name}: address_type is required for Bluetooth connection. "
                "The connection attempt cannot proceed without a valid address_type."
            )
            raise ValueError(msg)

        if has_cache:
            # REMOTE_CACHING feature with cache: requestor has services and mtu cached
            request_type = BluetoothDeviceRequestType.CONNECT_V3_WITH_CACHE
        elif feature_flags & BluetoothProxyFeature.REMOTE_CACHING:
            # REMOTE_CACHING feature without cache: esp will wipe the service list after sending to save memory
            request_type = BluetoothDeviceRequestType.CONNECT_V3_WITHOUT_CACHE
        else:
            # ESPHome device does not support REMOTE_CACHING feature: old CONNECT method is no longer supported
            msg = (
                f"{self.log_name}: ESPHome device does not support REMOTE_CACHING feature. "
                "Please update the ESPHome device to version 2022.12.0 or later."
            )
            raise ValueError(msg)

        if self._debug_enabled:
            _LOGGER.debug("%s: Using connection version %s", address, request_type)

        def on_bluetooth_connection_state_with_notify_cleanup(
            connected: bool, mtu: int, error: int
        ) -> None:
            """Wrap connection state callback to clean up notify callbacks on disconnect."""
            if not connected:
                self.bluetooth_gatt_stop_notify_for_address(address)
            on_bluetooth_connection_state(connected, mtu, error)

        unsub = self._get_connection().send_message_callback_response(
            BluetoothDeviceRequest(
                address=address,
                request_type=request_type,
                has_address_type=True,  # Always true since we now require address_type
                address_type=address_type,
            ),
            partial(
                on_bluetooth_device_connection_response,
                connect_future,
                address,
                on_bluetooth_connection_state_with_notify_cleanup,
            ),
            (BluetoothDeviceConnectionResponse,),
        )

        loop = self._loop
        timeout_handle = loop.call_at(
            loop.time() + timeout, handle_timeout, connect_future
        )
        try:
            await connect_future
        except TimeoutError as err:
            # Unsub before disconnecting so the disconnect message is not
            # propagated back to the caller — we are going to raise a
            # TimeoutAPIError instead.
            unsub()
            # Disconnect before raising the exception so the slot is
            # recovered before the timeout is raised, avoiding a race
            # where we run out of slots even though we have one.
            addr = to_human_readable_address(address)
            if self._debug_enabled:
                _LOGGER.debug("%s: Connecting timed out, waiting for disconnect", addr)
            disconnect_timed_out = (
                not await self._bluetooth_device_disconnect_guard_timeout(
                    address, disconnect_timeout
                )
            )
            msg = (
                f"Timeout waiting for connect response while connecting to {addr} "
                f"after {timeout}s, disconnect timed out: {disconnect_timed_out}, "
                f" after {disconnect_timeout}s"
            )
            raise TimeoutAPIError(msg) from err
        except asyncio.CancelledError:
            unsub()
            self._bluetooth_disconnect_no_wait(address)
            # Distinguish an outside cancellation of our task from a
            # cancellation of the connect_future itself. If the current
            # task is not actually being cancelled, convert the
            # CancelledError into an APIConnectionError so callers (and
            # their retry logic) can treat it as a normal connection
            # failure instead of aborting.
            current_task = asyncio.current_task()
            if current_task is None or not current_task.cancelling():
                addr = to_human_readable_address(address)
                msg = f"Connect attempt to {addr} was cancelled"
                raise APIConnectionError(msg) from None
            raise
        except BaseException:
            unsub()
            self._bluetooth_disconnect_no_wait(address)
            raise
        finally:
            timeout_handle.cancel()

        return unsub

    async def _bluetooth_device_disconnect_guard_timeout(
        self, address: int, timeout: float
    ) -> bool:
        """Disconnect from a Bluetooth device and guard against timeout.

        Return true if the disconnect was successful, false if it timed out.
        """
        try:
            await self.bluetooth_device_disconnect(address, timeout=timeout)
        except TimeoutAPIError:
            if self._debug_enabled:
                _LOGGER.debug(
                    "%s: Disconnect timed out: %s",
                    to_human_readable_address(address),
                    timeout,
                )
            return False
        return True

    async def bluetooth_device_pair(
        self, address: int, timeout: float = DEFAULT_BLE_TIMEOUT
    ) -> BluetoothDevicePairing:
        return BluetoothDevicePairing.from_pb(
            await self._bluetooth_device_request_watch_connection(
                address,
                BluetoothDeviceRequestType.PAIR,
                (BluetoothDevicePairingResponse,),
                timeout,
            )
        )

    async def bluetooth_device_unpair(
        self, address: int, timeout: float = DEFAULT_BLE_TIMEOUT
    ) -> BluetoothDeviceUnpairing:
        return BluetoothDeviceUnpairing.from_pb(
            await self._bluetooth_device_request_watch_connection(
                address,
                BluetoothDeviceRequestType.UNPAIR,
                (BluetoothDeviceUnpairingResponse,),
                timeout,
            )
        )

    async def bluetooth_device_clear_cache(
        self, address: int, timeout: float = DEFAULT_BLE_TIMEOUT
    ) -> BluetoothDeviceClearCache:
        return BluetoothDeviceClearCache.from_pb(
            await self._bluetooth_device_request_watch_connection(
                address,
                BluetoothDeviceRequestType.CLEAR_CACHE,
                (BluetoothDeviceClearCacheResponse,),
                timeout,
            )
        )

    async def bluetooth_device_set_connection_params(
        self,
        address: int,
        min_interval: int,
        max_interval: int,
        latency: int,
        timeout: int,
        api_timeout: float = DEFAULT_BLE_TIMEOUT,
    ) -> None:
        """Set BLE connection parameters on a connected device."""
        _validate_connection_params(min_interval, max_interval, latency, timeout)
        msg_types = (BluetoothSetConnectionParamsResponse,)
        types_with_response = (BluetoothDeviceConnectionResponse, *msg_types)
        req = BluetoothSetConnectionParamsRequest(
            address=address,
            min_interval=min_interval,
            max_interval=max_interval,
            latency=latency,
            timeout=timeout,
        )
        [response] = await self._get_connection().send_messages_await_response_complex(
            (req,),
            partial(on_bluetooth_message_types, address, types_with_response),
            partial(on_bluetooth_message_types, address, types_with_response),
            types_with_response,
            api_timeout,
        )
        self._raise_for_ble_connection_change(address, response, msg_types)
        resp: BluetoothSetConnectionParamsResponse = response
        if resp.error != 0:
            raise BluetoothConnectionParamsAPIError(address, resp.error)

    async def bluetooth_device_read_rssi(
        self, address: int, timeout: float = DEFAULT_BLE_TIMEOUT
    ) -> int:
        """Read the RSSI of an open connection in dBm, 127 if not available."""
        msg_types = (BluetoothReadRSSIResponse,)
        types_with_response = (BluetoothDeviceConnectionResponse, *msg_types)
        [response] = await self._get_connection().send_messages_await_response_complex(
            (BluetoothReadRSSIRequest(address=address),),
            partial(on_bluetooth_message_types, address, types_with_response),
            partial(on_bluetooth_message_types, address, types_with_response),
            types_with_response,
            timeout,
        )
        self._raise_for_ble_connection_change(address, response, msg_types)
        resp: BluetoothReadRSSIResponse = response
        if resp.error != 0:
            raise BluetoothReadRSSIAPIError(address, resp.error)
        rssi: int = resp.rssi
        return rssi

    async def bluetooth_device_disconnect(
        self, address: int, timeout: float = DEFAULT_BLE_DISCONNECT_TIMEOUT
    ) -> None:
        """Disconnect from a Bluetooth device."""
        await self._bluetooth_device_request(
            address,
            BluetoothDeviceRequestType.DISCONNECT,
            lambda msg: msg.address == address and not msg.connected,
            (BluetoothDeviceConnectionResponse,),
            timeout,
        )

    async def _bluetooth_device_request_watch_connection(
        self,
        address: int,
        request_type: BluetoothDeviceRequestType,
        msg_types: tuple[type[message.Message], ...],
        timeout: float,
    ) -> message.Message:
        """Send a BluetoothDeviceRequest watch for the connection state to change."""
        types_with_response = (BluetoothDeviceConnectionResponse, *msg_types)
        response = await self._bluetooth_device_request(
            address,
            request_type,
            partial(on_bluetooth_message_types, address, types_with_response),
            types_with_response,
            timeout,
        )
        self._raise_for_ble_connection_change(address, response, msg_types)
        return response

    def _raise_for_ble_connection_change(
        self,
        address: int,
        response: BluetoothDeviceConnectionResponse,
        msg_types: tuple[type[message.Message], ...],
    ) -> None:
        """Raise an exception if the connection status changed."""
        if type(response) is not BluetoothDeviceConnectionResponse:
            return
        response_names = message_types_to_names(msg_types)
        human_readable_address = to_human_readable_address(address)
        msg = (
            f"Peripheral {human_readable_address} changed connection status while waiting for "
            f"{response_names}: {to_human_readable_gatt_error(response.error)} "
            f"({response.error})"
        )
        raise BluetoothConnectionDroppedError(msg)

    def bluetooth_device_disconnect_no_wait(self, address: int) -> None:
        """Disconnect from a Bluetooth device without waiting for a response.

        Sends the disconnect request and returns immediately instead of
        awaiting the device's connection state change, so a cleanup or
        cancellation path can release the connection slot without an
        uncancellable wait. The device frees the slot when it processes
        the request and reports the state change through the usual
        subscriptions.

        Raises APIConnectionError if the API connection is not open.
        """
        self._bluetooth_disconnect_no_wait(address)

    def _bluetooth_disconnect_no_wait(self, address: int) -> None:
        """Disconnect from a Bluetooth device without waiting for a response."""
        self._get_connection().send_message(
            BluetoothDeviceRequest(
                address=address, request_type=BluetoothDeviceRequestType.DISCONNECT
            )
        )

    async def _bluetooth_device_request(
        self,
        address: int,
        request_type: BluetoothDeviceRequestType,
        predicate_func: Callable[[BluetoothDeviceConnectionResponse], bool],
        msg_types: tuple[type[message.Message], ...],
        timeout: float,
    ) -> message.Message:
        """Send a BluetoothDeviceRequest and wait for a response."""
        req = BluetoothDeviceRequest(address=address, request_type=request_type)
        [response] = await self._get_connection().send_messages_await_response_complex(
            (req,),
            predicate_func,
            predicate_func,
            msg_types,
            timeout,
        )
        return response

    async def bluetooth_gatt_get_services(
        self, address: int
    ) -> ESPHomeBluetoothGATTServices:
        error_types = (BluetoothGATTErrorResponse, BluetoothDeviceConnectionResponse)
        append_types = (*error_types, BluetoothGATTGetServicesResponse)
        stop_types = (*error_types, BluetoothGATTGetServicesDoneResponse)
        msg_types = (
            BluetoothGATTGetServicesResponse,
            BluetoothGATTGetServicesDoneResponse,
            BluetoothGATTErrorResponse,
        )
        resp = await self._get_connection().send_messages_await_response_complex(
            (BluetoothGATTGetServicesRequest(address=address),),
            partial(on_bluetooth_message_types, address, append_types),
            partial(on_bluetooth_message_types, address, stop_types),
            (*msg_types, BluetoothDeviceConnectionResponse),
            DEFAULT_BLE_TIMEOUT,
        )
        services = []
        for msg in resp:
            self._raise_for_ble_connection_change(address, msg, msg_types)
            if type(msg) is BluetoothGATTErrorResponse:
                raise BluetoothGATTAPIError(BluetoothGATTError.from_pb(msg))
            services.extend(BluetoothGATTServices.from_pb(msg).services)

        return ESPHomeBluetoothGATTServices(address=address, services=services)  # type: ignore[call-arg]

    async def bluetooth_gatt_read(
        self,
        address: int,
        handle: int,
        timeout: float = DEFAULT_BLE_TIMEOUT,
    ) -> bytearray:
        return await self._bluetooth_gatt_read(
            BluetoothGATTReadRequest,
            address,
            handle,
            timeout,
        )

    async def bluetooth_gatt_read_descriptor(
        self,
        address: int,
        handle: int,
        timeout: float = DEFAULT_BLE_TIMEOUT,
    ) -> bytearray:
        """Read a GATT descriptor."""
        return await self._bluetooth_gatt_read(
            BluetoothGATTReadDescriptorRequest,
            address,
            handle,
            timeout,
        )

    async def _bluetooth_gatt_read(
        self,
        req_type: (type[BluetoothGATTReadDescriptorRequest | BluetoothGATTReadRequest]),
        address: int,
        handle: int,
        timeout: float,
    ) -> bytearray:
        """Perform a GATT read."""
        resp = await self._send_bluetooth_message_await_response(
            address,
            handle,
            req_type(address=address, handle=handle),
            BluetoothGATTReadResponse,
            timeout,
        )
        if TYPE_CHECKING:
            assert isinstance(resp, BluetoothGATTReadResponse)
        return bytearray(resp.data)

    async def bluetooth_gatt_write(
        self,
        address: int,
        handle: int,
        data: bytes,
        response: bool,
        timeout: float = DEFAULT_BLE_TIMEOUT,
    ) -> None:
        await self._bluetooth_gatt_write(
            address,
            handle,
            BluetoothGATTWriteRequest(response=response, data=data),
            timeout,
            response,
        )

    async def bluetooth_gatt_write_descriptor(
        self,
        address: int,
        handle: int,
        data: bytes,
        timeout: float = DEFAULT_BLE_TIMEOUT,
        wait_for_response: bool = True,
    ) -> None:
        await self._bluetooth_gatt_write(
            address,
            handle,
            BluetoothGATTWriteDescriptorRequest(data=data),
            timeout,
            wait_for_response,
        )

    async def _bluetooth_gatt_write(
        self,
        address: int,
        handle: int,
        req: BluetoothGATTWriteDescriptorRequest | BluetoothGATTWriteRequest,
        timeout: float,
        wait_for_response: bool,
    ) -> None:
        """Perform a GATT write to a char or descriptor."""
        req.address = address
        req.handle = handle
        if not wait_for_response:
            self._get_connection().send_message(req)
            return
        await self._send_bluetooth_message_await_response(
            address,
            handle,
            req,
            BluetoothGATTWriteResponse,
            timeout,
        )

    async def bluetooth_gatt_start_notify(
        self,
        address: int,
        handle: int,
        on_bluetooth_gatt_notify: Callable[[int, bytearray], None],
        timeout: float = 10.0,
    ) -> tuple[Callable[[], Coroutine[Any, Any, None]], Callable[[], None]]:
        """Start a notify session for a GATT characteristic.

        Returns two functions that can be used to stop the notify.

        The first function is a coroutine that can be awaited to stop the notify.

        The second function is a callback that can be called to remove the notify
        callbacks without stopping the notify session on the remote device, which
        should be used when the connection is lost.
        """
        remove_callback = self._get_connection().add_message_callback(
            partial(
                on_bluetooth_gatt_notify_data_response,
                address,
                handle,
                on_bluetooth_gatt_notify,
            ),
            (BluetoothGATTNotifyDataResponse,),
        )

        try:
            await self._send_bluetooth_message_await_response(
                address,
                handle,
                BluetoothGATTNotifyRequest(address=address, handle=handle, enable=True),
                BluetoothGATTNotifyResponse,
                timeout,
            )
        except Exception:
            remove_callback()
            raise

        key = (address, handle)
        self._notify_callbacks[key] = remove_callback

        async def stop_notify() -> None:
            self.bluetooth_gatt_stop_notify(address, handle)

        def wrapped_remove_callback() -> None:
            self._notify_callbacks.pop(key, None)
            remove_callback()

        return stop_notify, wrapped_remove_callback

    def bluetooth_gatt_stop_notify(self, address: int, handle: int) -> None:
        """Stop a notify session for a GATT characteristic.

        This is a synchronous method that can be safely called from
        exception handlers without awaiting.
        """
        key = (address, handle)
        if remove_callback := self._notify_callbacks.pop(key, None):
            remove_callback()

        if self._connection is not None:
            self._connection.send_message(
                BluetoothGATTNotifyRequest(address=address, handle=handle, enable=False)
            )

    def bluetooth_gatt_stop_notify_for_address(self, address: int) -> None:
        """Stop all notify sessions for a Bluetooth device.

        This is a synchronous method that removes all notify callbacks
        for a given address. It does not send disable messages since
        this is typically called when the device has disconnected.
        """
        keys_to_remove = [key for key in self._notify_callbacks if key[0] == address]
        for key in keys_to_remove:
            if remove_callback := self._notify_callbacks.pop(key, None):
                remove_callback()

    def subscribe_home_assistant_states(
        self,
        on_state_sub: Callable[[str, str | None], None],
        on_state_request: Callable[[str, str | None], None] | None = None,
    ) -> None:
        self._get_connection().send_message_callback_response(
            SubscribeHomeAssistantStatesRequest(),
            partial(
                on_subscribe_home_assistant_state_response,
                on_state_sub,
                on_state_request,
            ),
            (SubscribeHomeAssistantStateResponse,),
        )

    def subscribe_home_assistant_states_and_services(
        self,
        on_state: Callable[[EntityState], None],
        on_service_call: Callable[[HomeassistantServiceCall], None],
        on_state_sub: Callable[[str, str | None], None],
        on_state_request: Callable[[str, str | None], None] | None = None,
    ) -> None:
        """Subscribe to all state updates and service calls in a single request.

        This is more efficient than calling the individual subscribe methods
        as it sends all subscription requests in a single packet.
        """
        connection = self._get_connection()

        # Register callbacks first to avoid missing any messages
        connection.add_message_callback(
            partial(on_state_msg, on_state, {}),
            _STATE_MSG_TYPES_EXCEPT_UPDATE,
        )
        self._add_update_state_callback(connection, on_state)
        connection.add_message_callback(
            partial(on_home_assistant_action_request, on_service_call),
            (HomeassistantActionRequest,),
        )
        connection.add_message_callback(
            partial(
                on_subscribe_home_assistant_state_response,
                on_state_sub,
                on_state_request,
            ),
            (SubscribeHomeAssistantStateResponse,),
        )

        # Send all three subscription requests at once
        connection.send_messages(
            (
                SubscribeStatesRequest(),
                SubscribeHomeassistantServicesRequest(),
                SubscribeHomeAssistantStatesRequest(),
            )
        )

    def send_home_assistant_state(
        self, entity_id: str, attribute: str | None, state: str
    ) -> None:
        self._get_connection().send_message(
            HomeAssistantStateResponse(
                entity_id=entity_id,
                state=state,
                attribute=attribute,
            )
        )

    def cover_command(  # noqa: C901  # pylint: disable=too-many-branches
        self,
        key: int,
        position: float | None = None,
        tilt: float | None = None,
        stop: bool = False,
        device_id: int = 0,
        *,
        stop_tilt: bool = False,
        toggle: bool = False,
    ) -> None:
        connection = self._get_connection()
        req = CoverCommandRequest(key=key, device_id=device_id)
        apiv = self.api_version
        if TYPE_CHECKING:
            assert apiv is not None
        if apiv >= APIVersion(1, 1):
            if position is not None:
                req.has_position = True
                req.position = position
            if tilt is not None:
                req.has_tilt = True
                req.tilt = tilt
            if stop:
                req.stop = stop
            if stop_tilt:
                req.stop_tilt = stop_tilt
            if toggle:
                req.toggle = toggle
        elif stop:
            req.legacy_command = LegacyCoverCommand.STOP
            req.has_legacy_command = True
        elif position == 1.0:
            req.legacy_command = LegacyCoverCommand.OPEN
            req.has_legacy_command = True
        elif position == 0.0:
            req.legacy_command = LegacyCoverCommand.CLOSE
            req.has_legacy_command = True
        connection.send_message(req)

    def fan_command(
        self,
        key: int,
        state: bool | None = None,
        speed: FanSpeed | None = None,
        speed_level: int | None = None,
        oscillating: bool | None = None,
        direction: FanDirection | None = None,
        preset_mode: str | None = None,
        device_id: int = 0,
    ) -> None:
        req = FanCommandRequest(key=key, device_id=device_id)
        if state is not None:
            req.has_state = True
            req.state = state
        if speed is not None:
            req.has_speed = True
            req.speed = speed
        if speed_level is not None:
            req.has_speed_level = True
            req.speed_level = speed_level
        if oscillating is not None:
            req.has_oscillating = True
            req.oscillating = oscillating
        if direction is not None:
            req.has_direction = True
            req.direction = direction
        if preset_mode is not None:
            req.has_preset_mode = True
            req.preset_mode = preset_mode
        self._get_connection().send_message(req)

    def light_command(  # noqa: C901  # pylint: disable=too-many-branches
        self,
        key: int,
        state: bool | None = None,
        brightness: float | None = None,
        color_mode: int | None = None,
        color_brightness: float | None = None,
        rgb: tuple[float, float, float] | None = None,
        white: float | None = None,
        color_temperature: float | None = None,
        cold_white: float | None = None,
        warm_white: float | None = None,
        transition_length: float | None = None,
        flash_length: float | None = None,
        effect: str | None = None,
        device_id: int = 0,
    ) -> None:
        req = LightCommandRequest(key=key, device_id=device_id)
        if state is not None:
            req.has_state = True
            req.state = state
        if brightness is not None:
            req.has_brightness = True
            req.brightness = brightness
        if color_mode is not None:
            req.has_color_mode = True
            req.color_mode = color_mode
        if color_brightness is not None:
            req.has_color_brightness = True
            req.color_brightness = color_brightness
        if rgb is not None:
            req.has_rgb = True
            req.red = rgb[0]
            req.green = rgb[1]
            req.blue = rgb[2]
        if white is not None:
            req.has_white = True
            req.white = white
        if color_temperature is not None:
            req.has_color_temperature = True
            req.color_temperature = color_temperature
        if cold_white is not None:
            req.has_cold_white = True
            req.cold_white = cold_white
        if warm_white is not None:
            req.has_warm_white = True
            req.warm_white = warm_white
        if transition_length is not None:
            req.has_transition_length = True
            req.transition_length = round(transition_length * 1000)
        if flash_length is not None:
            req.has_flash_length = True
            req.flash_length = round(flash_length * 1000)
        if effect is not None:
            req.has_effect = True
            req.effect = effect
        self._get_connection().send_message(req)

    def switch_command(self, key: int, state: bool, device_id: int = 0) -> None:
        self._get_connection().send_message(
            SwitchCommandRequest(key=key, state=state, device_id=device_id)
        )

    def climate_command(  # noqa: C901  # pylint: disable=too-many-branches
        self,
        key: int,
        mode: ClimateMode | None = None,
        target_temperature: float | None = None,
        target_temperature_low: float | None = None,
        target_temperature_high: float | None = None,
        fan_mode: ClimateFanMode | None = None,
        swing_mode: ClimateSwingMode | None = None,
        custom_fan_mode: str | None = None,
        preset: ClimatePreset | None = None,
        custom_preset: str | None = None,
        target_humidity: float | None = None,
        device_id: int = 0,
    ) -> None:
        connection = self._get_connection()
        req = ClimateCommandRequest(key=key, device_id=device_id)
        if mode is not None:
            req.has_mode = True
            req.mode = mode
        if target_temperature is not None:
            req.has_target_temperature = True
            req.target_temperature = target_temperature
        if target_temperature_low is not None:
            req.has_target_temperature_low = True
            req.target_temperature_low = target_temperature_low
        if target_temperature_high is not None:
            req.has_target_temperature_high = True
            req.target_temperature_high = target_temperature_high
        if fan_mode is not None:
            req.has_fan_mode = True
            req.fan_mode = fan_mode
        if swing_mode is not None:
            req.has_swing_mode = True
            req.swing_mode = swing_mode
        if custom_fan_mode is not None:
            req.has_custom_fan_mode = True
            req.custom_fan_mode = custom_fan_mode
        if preset is not None:
            apiv = self.api_version
            if TYPE_CHECKING:
                assert apiv is not None
            if apiv < APIVersion(1, 5):
                req.unused_has_legacy_away = True
                req.unused_legacy_away = preset == ClimatePreset.AWAY
            else:
                req.has_preset = True
                req.preset = preset
        if custom_preset is not None:
            req.has_custom_preset = True
            req.custom_preset = custom_preset
        if target_humidity is not None:
            req.has_target_humidity = True
            req.target_humidity = target_humidity
        connection.send_message(req)

    def number_command(self, key: int, state: float, device_id: int = 0) -> None:
        self._get_connection().send_message(
            NumberCommandRequest(key=key, state=state, device_id=device_id)
        )

    def date_command(
        self, key: int, year: int, month: int, day: int, device_id: int = 0
    ) -> None:
        self._get_connection().send_message(
            DateCommandRequest(
                key=key, year=year, month=month, day=day, device_id=device_id
            )
        )

    def time_command(
        self, key: int, hour: int, minute: int, second: int, device_id: int = 0
    ) -> None:
        self._get_connection().send_message(
            TimeCommandRequest(
                key=key, hour=hour, minute=minute, second=second, device_id=device_id
            )
        )

    def datetime_command(
        self,
        key: int,
        epoch_seconds: int,
        device_id: int = 0,
    ) -> None:
        self._get_connection().send_message(
            DateTimeCommandRequest(
                key=key,
                epoch_seconds=epoch_seconds,
                device_id=device_id,
            )
        )

    def select_command(self, key: int, state: str, device_id: int = 0) -> None:
        self._get_connection().send_message(
            SelectCommandRequest(key=key, state=state, device_id=device_id)
        )

    def siren_command(
        self,
        key: int,
        state: bool | None = None,
        tone: str | None = None,
        volume: float | None = None,
        duration: int | None = None,
        device_id: int = 0,
    ) -> None:
        req = SirenCommandRequest(key=key, device_id=device_id)
        if state is not None:
            req.state = state
            req.has_state = True
        if tone is not None:
            req.tone = tone
            req.has_tone = True
        if volume is not None:
            req.volume = volume
            req.has_volume = True
        if duration is not None:
            req.duration = duration
            req.has_duration = True
        self._get_connection().send_message(req)

    def button_command(self, key: int, device_id: int = 0) -> None:
        self._get_connection().send_message(
            ButtonCommandRequest(key=key, device_id=device_id)
        )

    def lock_command(
        self,
        key: int,
        command: LockCommand,
        code: str | None = None,
        device_id: int = 0,
    ) -> None:
        req = LockCommandRequest(key=key, command=command, device_id=device_id)
        if code is not None:
            req.code = code
        self._get_connection().send_message(req)

    def valve_command(
        self,
        key: int,
        position: float | None = None,
        stop: bool = False,
        device_id: int = 0,
    ) -> None:
        req = ValveCommandRequest(key=key, device_id=device_id)
        if position is not None:
            req.has_position = True
            req.position = position
        if stop:
            req.stop = stop
        self._get_connection().send_message(req)

    def water_heater_command(
        self,
        key: int,
        *,
        mode: int | None = None,
        target_temperature: float | None = None,
        target_temperature_low: float | None = None,
        target_temperature_high: float | None = None,
        away: bool | None = None,
        on: bool | None = None,
        device_id: int = 0,
    ) -> None:
        req = WaterHeaterCommandRequest(key=key, device_id=device_id)

        if mode is not None:
            req.has_fields |= WaterHeaterCommandField.MODE
            req.mode = mode

        if target_temperature is not None:
            req.has_fields |= WaterHeaterCommandField.TARGET_TEMPERATURE
            req.target_temperature = target_temperature

        # Use the new granular AWAY_STATE/ON_STATE fields instead of the
        # deprecated combined STATE field. Water heater support only shipped
        # in HA 2026.2.0/ESPHome 2026.1.0 so early adopters can update
        # their devices; no need for legacy STATE backward compat.
        if away is not None:
            req.has_fields |= WaterHeaterCommandField.AWAY_STATE
            if away:
                req.state |= WaterHeaterStateFlag.AWAY

        if on is not None:
            req.has_fields |= WaterHeaterCommandField.ON_STATE
            if on:
                req.state |= WaterHeaterStateFlag.ON

        if target_temperature_low is not None:
            req.has_fields |= WaterHeaterCommandField.TARGET_TEMPERATURE_LOW
            req.target_temperature_low = target_temperature_low

        if target_temperature_high is not None:
            req.has_fields |= WaterHeaterCommandField.TARGET_TEMPERATURE_HIGH
            req.target_temperature_high = target_temperature_high

        self._get_connection().send_message(req)

    def media_player_command(
        self,
        key: int,
        *,
        command: MediaPlayerCommand | None = None,
        volume: float | None = None,
        media_url: str | None = None,
        announcement: bool | None = None,
        device_id: int = 0,
    ) -> None:
        req = MediaPlayerCommandRequest(key=key, device_id=device_id)
        if command is not None:
            req.command = command
            req.has_command = True
        if volume is not None:
            req.volume = volume
            req.has_volume = True
        if media_url is not None:
            req.media_url = media_url
            req.has_media_url = True
        if announcement is not None:
            req.announcement = announcement
            req.has_announcement = True
        self._get_connection().send_message(req)

    def text_command(self, key: int, state: str, device_id: int = 0) -> None:
        self._get_connection().send_message(
            TextCommandRequest(key=key, state=state, device_id=device_id)
        )

    def update_command(
        self, key: int, command: UpdateCommand, device_id: int = 0
    ) -> None:
        self._get_connection().send_message(
            UpdateCommandRequest(key=key, command=command, device_id=device_id)
        )

    def _add_update_state_callback(
        self, connection: APIConnection, on_state: Callable[[EntityState], None]
    ) -> None:
        connection.add_message_callback(
            partial(_on_update_state_msg, on_state, self._update_checks),
            (UpdateStateResponse,),
        )

    def _answer_update_checks_on(self, connection: APIConnection) -> None:
        """Answer the update checks the device sends, as the hello offers."""
        if self._params.client_features & ClientFeature.UPDATE_CHECKS:
            connection.add_message_callback(
                partial(self._on_update_check_request, connection, self._update_checks),
                (UpdateCheckRequest,),
            )

    def _on_update_check_request(
        self, connection: APIConnection, checks: UpdateChecks, msg: UpdateCheckRequest
    ) -> None:
        checks.asked(msg.key, msg.device_id, msg.request_id)
        if not checks.start(msg.manifest_url):
            # The device downloads the manifest itself; a warning once per connection
            _LOGGER.log(
                logging.WARNING if checks.first_refusal() else logging.DEBUG,
                "%s: Too many update checks at once; %s not checked",
                self.log_name,
                url_for_log(msg.manifest_url),
            )
            self._send_update_check_reply(connection, checks, msg, None)
            return
        self._create_background_task(self._answer_update_check(connection, checks, msg))

    async def _answer_update_check(
        self, connection: APIConnection, checks: UpdateChecks, msg: UpdateCheckRequest
    ) -> None:
        reply: UpdateCheckResultRequest | None = None
        try:
            reply, summary = await answer_update_check(msg)
            if reply is not None:
                checks.remember(
                    msg.key,
                    msg.device_id,
                    msg.request_id,
                    reply.latest_version,
                    summary,
                )
        except Exception as err:  # noqa: BLE001
            log_unexpected_error(
                msg.manifest_url,
                err,
                f"{self.log_name}: Failed to check update manifest",
            )
        finally:
            # The reply first: the device waits for it
            self._send_update_check_reply(connection, checks, msg, reply)
            checks.finish(msg.manifest_url)

    def _send_update_check_reply(
        self,
        connection: APIConnection,
        checks: UpdateChecks,
        msg: UpdateCheckRequest,
        reply: UpdateCheckResultRequest | None,
    ) -> None:
        # The device waits for an answer, so every path sends one; an empty one says
        # "could not check". It may ask before the connection finishes, after the hello.
        if reply is None:
            # The device may now download the manifest itself; notes come from that
            checks.forget(msg.key, msg.device_id, msg.request_id)
            reply = UpdateCheckResultRequest(
                key=msg.key, device_id=msg.device_id, request_id=msg.request_id
            )
        try:
            connection.send_message(reply)
        except APIConnectionError as err:
            _LOGGER.debug(
                "%s: Disconnected before answering the update check of %s: %s",
                self.log_name,
                url_for_log(msg.manifest_url),
                err,
            )
        except Exception:
            # Sent from a background task nobody awaits
            _LOGGER.exception(
                "%s: Failed to answer the update check of %s",
                self.log_name,
                url_for_log(msg.manifest_url),
            )

    async def execute_service(
        self,
        service: UserService,
        data: ExecuteServiceDataType,
        *,
        return_response: bool | None = None,
        timeout: float = DEFAULT_EXECUTE_SERVICE_TIMEOUT,
    ) -> ExecuteServiceResponseModel | None:
        connection = self._get_connection()
        # Generate call_id when response callback is provided
        call_id = next(self._call_id_counter) if return_response is not None else 0
        req = ExecuteServiceRequest(
            key=service.key,
            call_id=call_id,
            return_response=return_response,
        )
        args = []
        apiv = self.api_version
        if TYPE_CHECKING:
            assert apiv is not None
        map_single = USER_SERVICE_MAP_SINGLE
        map_array = USER_SERVICE_MAP_ARRAY
        for arg_desc in service.args:
            arg = ExecuteServiceArgument()
            val = data[arg_desc.name]
            if arg_desc.type in map_array:
                attr = getattr(arg, map_array[arg_desc.type])
                attr.extend(val)
            elif arg_desc.type == UserServiceArgType.INT:
                int_type = "int_" if apiv >= APIVersion(1, 3) else "legacy_int"
                setattr(arg, int_type, val)
            else:
                assert arg_desc.type in map_single  # noqa: S101  # exhaustiveness check
                setattr(arg, map_single[arg_desc.type], val)

            args.append(arg)
        # pylint: disable=no-member
        req.args.extend(args)

        # Register callback for response if provided
        if return_response is not None:
            response_event = asyncio.Event()
            response_msg: ExecuteServiceResponseModel | None = None

            def _on_response(msg: ExecuteServiceResponse) -> None:
                nonlocal response_msg
                if msg.call_id == call_id:
                    response_msg = ExecuteServiceResponseModel.from_pb(msg)
                    response_event.set()

            unsub = connection.add_message_callback(
                _on_response,
                (ExecuteServiceResponse,),
            )

            try:
                connection.send_message(req)
                await asyncio.wait_for(response_event.wait(), timeout=timeout)
                return response_msg
            finally:
                unsub()
        else:
            connection.send_message(req)

        return None

    def _request_image(self, *, single: bool = False, stream: bool = False) -> None:
        self._get_connection().send_message(
            CameraImageRequest(single=single, stream=stream)
        )

    def request_single_image(self) -> None:
        self._request_image(single=True)

    def request_image_stream(self) -> None:
        self._request_image(stream=True)

    @overload
    def subscribe_voice_assistant(
        self,
        *,
        handle_start: VoiceAssistantStartHandler,
        handle_stop: Callable[[bool], Coroutine[Any, Any, None]],
        handle_audio: VoiceAssistantAudioHandler | None = None,
        handle_announcement_finished: VoiceAssistantAnnounceFinishedHandler
        | None = None,
        wake_word_audio: Literal[False] = False,
    ) -> Callable[[], None]: ...

    @overload
    def subscribe_voice_assistant(
        self,
        *,
        handle_start: VoiceAssistantWakeWordStartHandler,
        handle_stop: Callable[[bool], Coroutine[Any, Any, None]],
        handle_audio: VoiceAssistantAudioHandler,
        handle_announcement_finished: VoiceAssistantAnnounceFinishedHandler
        | None = None,
        wake_word_audio: Literal[True],
    ) -> Callable[[], None]: ...

    @overload
    def subscribe_voice_assistant(
        self,
        *,
        handle_start: VoiceAssistantOptionalWakeWordStartHandler,
        handle_stop: Callable[[bool], Coroutine[Any, Any, None]],
        handle_audio: VoiceAssistantAudioHandler | None = None,
        handle_announcement_finished: VoiceAssistantAnnounceFinishedHandler
        | None = None,
        wake_word_audio: bool = False,
    ) -> Callable[[], None]: ...

    def subscribe_voice_assistant(  # noqa: C901  # high-fan-in command builder with many optional features
        self,
        *,
        handle_start: VoiceAssistantStartHandler | VoiceAssistantWakeWordStartHandler,
        handle_stop: Callable[[bool], Coroutine[Any, Any, None]],
        handle_audio: VoiceAssistantAudioHandler | None = None,
        handle_announcement_finished: VoiceAssistantAnnounceFinishedHandler
        | None = None,
        wake_word_audio: bool = False,
    ) -> Callable[[], None]:
        """Subscribe to voice assistant messages from the device.

        handle_start: called when the devices requests a server to send audio data to.
                      This callback is asynchronous and returns the port number the server is started on.

        handle_stop: called when the device has stopped sending audio data and the pipeline should be closed or aborted.

        handle_audio: called when a chunk of audio is sent from the device.

        handle_announcement_finished: called when a VoiceAssistantAnnounceFinished message is sent from the device.

        wake_word_audio: requests the audio the device buffered before each wake word it detects,
                         sent ahead of the live audio. Requires handle_audio. handle_start is then
                         called with a fifth argument: the VoiceAssistantWakeWordAudio of the
                         detection, or None when the pipeline was not started by one.
                         handle_audio may be called before handle_start returns.

        Returns a callback to unsubscribe.
        """
        if wake_word_audio and handle_audio is None:
            msg = "wake_word_audio requires handle_audio"
            raise ValueError(msg)

        connection = self._get_connection()

        start_task: asyncio.Task[int | None] | None = None

        def _started(fut: asyncio.Task[int | None]) -> None:
            if self._connection is not None and not fut.cancelled():
                port = fut.result()
                if port is not None:
                    self._connection.send_message(VoiceAssistantResponse(port=port))
                else:
                    _LOGGER.error("Server could not be started")
                    self._connection.send_message(VoiceAssistantResponse(error=True))

        def _on_voice_assistant_request(msg: VoiceAssistantRequest) -> None:
            nonlocal start_task

            command = VoiceAssistantCommand.from_pb(msg)
            if command.start:
                wake_word_phrase: str | None = command.wake_word_phrase
                if wake_word_phrase == "":
                    wake_word_phrase = None
                # The overloads tie the handler's arity to wake_word_audio
                if wake_word_audio:
                    coro = cast("VoiceAssistantWakeWordStartHandler", handle_start)(
                        command.conversation_id,
                        command.flags,
                        command.audio_settings,
                        wake_word_phrase,
                        command.wake_word_audio,
                    )
                else:
                    coro = cast("VoiceAssistantStartHandler", handle_start)(
                        command.conversation_id,
                        command.flags,
                        command.audio_settings,
                        wake_word_phrase,
                    )
                start_task = create_eager_task(coro)
                start_task.add_done_callback(_started)
                # We hold a reference to the start_task in unsub function
                # so we don't need to add it to the background tasks.
            else:
                self._create_background_task(handle_stop(True))

        remove_callbacks = []
        flags = 0
        if wake_word_audio:
            flags |= VoiceAssistantSubscriptionFlag.WAKE_WORD_AUDIO
        if handle_audio is not None:
            flags |= VoiceAssistantSubscriptionFlag.API_AUDIO

            def _on_voice_assistant_audio(msg: VoiceAssistantAudio) -> None:
                audio = VoiceAssistantAudioData.from_pb(msg)
                if audio.end:
                    self._create_background_task(handle_stop(False))
                else:
                    self._create_background_task(handle_audio(audio.data, audio.data2))

            remove_callbacks.append(
                connection.add_message_callback(
                    _on_voice_assistant_audio, (VoiceAssistantAudio,)
                )
            )

        connection.send_message(
            SubscribeVoiceAssistantRequest(subscribe=True, flags=flags)
        )

        remove_callbacks.append(
            connection.add_message_callback(
                _on_voice_assistant_request, (VoiceAssistantRequest,)
            )
        )

        if handle_announcement_finished is not None:

            def _on_voice_assistant_announcement_finished(
                msg: VoiceAssistantAnnounceFinished,
            ) -> None:
                finished = VoiceAssistantAnnounceFinishedModel.from_pb(msg)
                self._create_background_task(handle_announcement_finished(finished))

            remove_callbacks.append(
                connection.add_message_callback(
                    _on_voice_assistant_announcement_finished,
                    (VoiceAssistantAnnounceFinished,),
                )
            )

        def unsub() -> None:
            if self._connection is not None:
                for remove_callback in remove_callbacks:
                    remove_callback()
                self._connection.send_message(
                    SubscribeVoiceAssistantRequest(subscribe=False)
                )

            if start_task is not None and not start_task.cancelled():
                start_task.cancel("Unsubscribing from voice assistant")

        return unsub

    def send_voice_assistant_event(
        self, event_type: VoiceAssistantEventType, data: dict[str, str] | None
    ) -> None:
        req = VoiceAssistantEventResponse(event_type=event_type)
        if data is not None:
            # pylint: disable=no-member
            req.data.extend(
                [
                    VoiceAssistantEventData(name=name, value=value)
                    for name, value in data.items()
                ]
            )
        self._get_connection().send_message(req)

    def send_voice_assistant_audio(self, data: bytes) -> None:
        req = VoiceAssistantAudio(data=data)
        self._get_connection().send_message(req)

    def send_voice_assistant_timer_event(
        self,
        event_type: VoiceAssistantTimerEventType,
        timer_id: str,
        name: str | None,
        total_seconds: int,
        seconds_left: int,
        is_active: bool,
    ) -> None:
        req = VoiceAssistantTimerEventResponse(
            event_type=event_type,
            timer_id=timer_id,
            name=name,
            total_seconds=total_seconds,
            seconds_left=seconds_left,
            is_active=is_active,
        )
        self._get_connection().send_message(req)

    async def send_voice_assistant_announcement_await_response(
        self,
        media_id: str,
        timeout: float,
        text: str = "",
        preannounce_media_id: str = "",
        start_conversation: bool = False,
    ) -> VoiceAssistantAnnounceFinishedModel:
        resp = await self._get_connection().send_message_await_response(
            VoiceAssistantAnnounceRequest(
                media_id=media_id,
                text=text,
                preannounce_media_id=preannounce_media_id,
                start_conversation=start_conversation,
            ),
            VoiceAssistantAnnounceFinished,
            timeout,
        )
        return VoiceAssistantAnnounceFinishedModel.from_pb(resp)

    async def get_voice_assistant_configuration(
        self,
        timeout: float,
        external_wake_words: list[VoiceAssistantExternalWakeWordModel] | None = None,
    ) -> VoiceAssistantConfigurationResponseModel:
        if external_wake_words is None:
            external_wake_words = []

        resp = await self._get_connection().send_message_await_response(
            VoiceAssistantConfigurationRequest(
                external_wake_words=[
                    VoiceAssistantExternalWakeWord(
                        id=ex_ww.id,
                        wake_word=ex_ww.wake_word,
                        trained_languages=ex_ww.trained_languages,
                        model_type=ex_ww.model_type,
                        model_size=ex_ww.model_size,
                        model_hash=ex_ww.model_hash,
                        url=ex_ww.url,
                    )
                    for ex_ww in external_wake_words
                ]
            ),
            VoiceAssistantConfigurationResponse,
            timeout,
        )
        return VoiceAssistantConfigurationResponseModel.from_pb(resp)

    async def set_voice_assistant_configuration(
        self, active_wake_words: list[str]
    ) -> None:
        req = VoiceAssistantSetConfiguration(active_wake_words=active_wake_words)
        self._get_connection().send_message(req)

    def alarm_control_panel_command(
        self,
        key: int,
        command: AlarmControlPanelCommand,
        code: str | None = None,
        device_id: int = 0,
    ) -> None:
        req = AlarmControlPanelCommandRequest(
            key=key, command=command, device_id=device_id
        )
        if code is not None:
            req.code = code
        self._get_connection().send_message(req)

    async def noise_encryption_set_key(
        self,
        key: bytes,
    ) -> bool:
        """Set the noise encryption key.

        For initial provisioning of an unprovisioned device
        (device_info.api_encryption_provisionable is True), connect with
        noise_psk=ZERO_NOISE_PSK so the key is not sent in plaintext.
        Sending an empty key clears the stored key.
        """
        req = NoiseEncryptionSetKeyRequest(key=key)
        resp = await self._get_connection().send_message_await_response(
            req, NoiseEncryptionSetKeyResponse
        )
        return NoiseEncryptionSetKeyResponseModel.from_pb(resp).success

    def send_homeassistant_action_response(
        self,
        call_id: int,
        success: bool = True,
        error_message: str = "",
        response_data: bytes = b"",
    ) -> None:
        """Send a service call response back to ESPHome."""
        req = HomeassistantActionResponse()
        req.call_id = call_id
        req.success = success
        req.error_message = error_message
        req.response_data = response_data
        self._get_connection().send_message(req)
