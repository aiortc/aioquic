import hmac
import ipaddress
import logging
import math
import os
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from functools import partial
from typing import Any

from .. import tls
from ..buffer import (
    UINT_VAR_MAX,
    UINT_VAR_MAX_SIZE,
    Buffer,
    BufferReadError,
    BufferWriter,
    size_uint_var,
)
from . import events
from .configuration import SMALLEST_MAX_DATAGRAM_SIZE, QuicConfiguration
from .congestion.base import K_GRANULARITY
from .crypto import CryptoError, CryptoPair, KeyUnavailableError, NoCallback
from .exceptions import (
    ConnectionConfigurationError,
    ConnectionStateError,
    DatagramFrameCapacityError,
    OutOfRangeError,
    StreamStateError,
    StreamTypeError,
)
from .logger import QuicLoggerTrace
from .packet import (
    CONNECTION_ID_MAX_SIZE,
    NON_ACK_ELICITING_FRAME_TYPES,
    PROBING_FRAME_TYPES,
    RETRY_INTEGRITY_TAG_SIZE,
    STATELESS_RESET_TOKEN_SIZE,
    QuicErrorCode,
    QuicFrameType,
    QuicHeader,
    QuicPacketType,
    QuicPreferredAddress,
    QuicProtocolVersion,
    QuicStreamFrame,
    QuicTransportParameters,
    QuicVersionInformation,
    get_retry_integrity_tag,
    get_spin_bit,
    pretty_protocol_version,
    pull_ack_frame,
    pull_quic_header,
    pull_quic_transport_parameters,
    push_ack_frame,
    push_quic_transport_parameters,
)
from .packet_builder import (
    PACKET_NUMBER_SEND_SIZE,
    QuicDeliveryState,
    QuicPacketBuilder,
    QuicPacketBuilderStop,
)
from .path_mtu import QuicPathMtuDiscovery
from .recovery import MAX_ACK_RANGES, QuicPacketRecovery, QuicPacketSpace
from .stream import (
    ErrorCodeChangedError,
    FinalSizeError,
    QuicStream,
    StreamFinishedError,
    TooManyRangesError,
)

logger = logging.getLogger("quic")

EPOCH_SHORTCUTS = {
    "I": tls.Epoch.INITIAL,
    "H": tls.Epoch.HANDSHAKE,
    "0": tls.Epoch.ZERO_RTT,
    "1": tls.Epoch.ONE_RTT,
}
MAX_EARLY_DATA = 0xFFFFFFFF
MAX_REMOTE_CHALLENGES = 32
MAX_LOCAL_CHALLENGES = 5
MAX_NETWORK_PATHS = 8
# Flow control windows grow up to this multiple of their configured size.
MAX_WINDOW_GROWTH = 16
SECRETS_LABELS = [
    [
        None,
        "CLIENT_EARLY_TRAFFIC_SECRET",
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
    ],
    [
        None,
        None,
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_TRAFFIC_SECRET_0",
    ],
]
STREAM_FLAGS = 0x07
STREAM_COUNT_MAX = 0x1000000000000000
MAX_PENDING_RETIRES = 100
MAX_PENDING_CRYPTO = 524288  # in bytes

NetworkAddress = Any

# frame sizes
ACK_FRAME_CAPACITY = 1 + 4 * UINT_VAR_MAX_SIZE  # + ACK ranges
APPLICATION_CLOSE_FRAME_CAPACITY = 1 + 2 * UINT_VAR_MAX_SIZE  # + reason length
CONNECTION_LIMIT_FRAME_CAPACITY = 1 + UINT_VAR_MAX_SIZE
HANDSHAKE_DONE_FRAME_CAPACITY = 1
MAX_STREAM_DATA_FRAME_CAPACITY = 1 + 2 * UINT_VAR_MAX_SIZE
NEW_CONNECTION_ID_FRAME_CAPACITY = (
    1 + 2 * UINT_VAR_MAX_SIZE + 1 + CONNECTION_ID_MAX_SIZE + STATELESS_RESET_TOKEN_SIZE
)
PATH_CHALLENGE_FRAME_CAPACITY = 1 + 8
PATH_RESPONSE_FRAME_CAPACITY = 1 + 8
PING_FRAME_CAPACITY = 1
RESET_STREAM_FRAME_CAPACITY = 1 + 3 * UINT_VAR_MAX_SIZE
RESET_STREAM_AT_FRAME_CAPACITY = 1 + 4 * UINT_VAR_MAX_SIZE
RETIRE_CONNECTION_ID_CAPACITY = 1 + UINT_VAR_MAX_SIZE
STOP_SENDING_FRAME_CAPACITY = 1 + 2 * UINT_VAR_MAX_SIZE
STREAMS_BLOCKED_CAPACITY = 1 + UINT_VAR_MAX_SIZE
TRANSPORT_CLOSE_FRAME_CAPACITY = 1 + 3 * UINT_VAR_MAX_SIZE  # + reason length


def EPOCHS(shortcut: str) -> frozenset[tls.Epoch]:
    return frozenset(EPOCH_SHORTCUTS[i] for i in shortcut)


def is_version_compatible(from_version: int, to_version: int) -> bool:
    """
    Return whether it is possible to perform compatible version negotiation
    from `from_version` to `to_version`.
    """
    # Version 1 is compatible with version 2 and vice versa. These are the
    # only compatible versions so far.
    return set([from_version, to_version]) == set(
        [QuicProtocolVersion.VERSION_1, QuicProtocolVersion.VERSION_2]
    )


def dump_cid(cid: bytes) -> str:
    return cid.hex()


def get_epoch(packet_type: QuicPacketType) -> tls.Epoch:
    if packet_type == QuicPacketType.INITIAL:
        return tls.Epoch.INITIAL
    elif packet_type == QuicPacketType.ZERO_RTT:
        return tls.Epoch.ZERO_RTT
    elif packet_type == QuicPacketType.HANDSHAKE:
        return tls.Epoch.HANDSHAKE
    else:
        return tls.Epoch.ONE_RTT


def get_transport_parameters(
    extensions: Iterable[tls.Extension],
) -> QuicTransportParameters:
    """
    Find and parse the QUIC transport parameters in a list of TLS extensions.

    Raises `KeyError` if they are missing and `ValueError` if they cannot be parsed.
    """
    data = dict(extensions)[tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS]
    return pull_quic_transport_parameters(Buffer(data=data))


def stream_is_client_initiated(stream_id: int) -> bool:
    """
    Return `True` if the stream ID designates a client-initiated stream,
    `False` if it designates a server-initiated one.

    :param stream_id: A stream ID.
    """
    return not (stream_id & 1)


def stream_is_unidirectional(stream_id: int) -> bool:
    """
    Return `True` if the stream ID designates a unidirectional stream, `False`
    if it designates a bidirectional one.

    :param stream_id: A stream ID.
    """
    return bool(stream_id & 2)


def truncate_reason_phrase(reason_phrase: str, max_size: int) -> str:
    """
    Return the reason phrase, shortened if its UTF-8 encoding is larger than
    `max_size` bytes.

    A shortened reason phrase ends with an ellipsis, or is empty if there is no
    room for one.
    """
    data = reason_phrase.encode("utf8")
    if len(data) <= max_size:
        return reason_phrase

    ellipsis = "…"
    text_size = max_size - len(ellipsis.encode("utf8"))
    if text_size < 0:
        return ""
    # Leave out the last character if it was split.
    return data[:text_size].decode("utf8", errors="ignore") + ellipsis


def validate_error_code(error_code: int) -> None:
    """
    Raises `OutOfRangeError` if the error code is not between 0 and 2^62 - 1
    (RFC 9000 section 20).
    """
    if not 0 <= error_code <= UINT_VAR_MAX:
        raise OutOfRangeError("Error code must be between 0 and 2^62 - 1")


def validate_frame_type(frame_type: int) -> None:
    """
    Raises `OutOfRangeError` if the frame type is not between 0 and 2^62 - 1
    (RFC 9000 section 12.4).
    """
    if not 0 <= frame_type <= UINT_VAR_MAX:
        raise OutOfRangeError("Frame type must be between 0 and 2^62 - 1")


def validate_reason_phrase(reason_phrase: str) -> None:
    """
    Raises `OutOfRangeError` if the reason phrase cannot be encoded as UTF-8
    (RFC 9000 section 19.19).
    """
    try:
        reason_phrase.encode("utf8")
    except UnicodeEncodeError as exc:
        raise OutOfRangeError("Reason phrase cannot be encoded as UTF-8") from exc


def validate_reliable_size(reliable_size: int) -> None:
    """
    Raises `OutOfRangeError` if the reliable size is not between 0 and 2^62 - 1
    (draft-ietf-quic-reliable-stream-reset section 4).
    """
    if not 0 <= reliable_size <= UINT_VAR_MAX:
        raise OutOfRangeError("Reliable size must be between 0 and 2^62 - 1")


def validate_stream_id(stream_id: int) -> None:
    """
    Raises `OutOfRangeError` if the stream ID is not between 0 and 2^62 - 1
    (RFC 9000 section 2.1).
    """
    if not 0 <= stream_id <= UINT_VAR_MAX:
        raise OutOfRangeError("Stream ID must be between 0 and 2^62 - 1")


class Limit:
    def __init__(self, frame_type: int, name: str, value: int):
        self.frame_type = frame_type
        self.name = name
        self.sent = value
        self.used = 0
        self.value = value


class QuicConnectionError(Exception):
    """
    An error which closes the connection, carrying the CONNECTION_CLOSE fields.

    This error is internal and MUST NOT be exposed to API users. It is raised
    while handling received packets, and :meth:`QuicConnection.receive_datagram`
    catches it to close the connection. Any other code path which a public
    method reaches MUST catch it, or check its input so that it is never raised.
    """

    def __init__(self, error_code: int, frame_type: int, reason_phrase: str):
        self.error_code = error_code
        self.frame_type = frame_type
        self.reason_phrase = reason_phrase

    def __str__(self) -> str:
        s = f"Error: {self.error_code:d}, reason: {self.reason_phrase}"
        if self.frame_type is not None:
            s += f", frame_type: {self.frame_type}"
        return s


class QuicConnectionAdapter(logging.LoggerAdapter):
    def process(self, msg: str, kwargs: Any) -> tuple[str, Any]:
        return f"[{self.extra['id']}] {msg}", kwargs


@dataclass
class QuicConnectionId:
    cid: bytes
    sequence_number: int
    stateless_reset_token: bytes = b""
    # Whether this connection ID was ever given to the peer (RFC 9000 section
    # 5.1.1). It is never cleared, so ConnectionIdIssued is only reported once.
    was_issued: bool = False
    # Whether a NEW_CONNECTION_ID frame for this connection ID is in flight or
    # acknowledged. It is cleared when that frame is lost, so the frame is sent
    # again.
    was_sent: bool = False


@dataclass(frozen=True, kw_only=True)
class QuicConnectionStatistics:
    """
    Statistics about a connection's current network path, as returned by
    :meth:`QuicConnection.get_statistics`.

    The field names are those of qlog's ``recovery:metrics_updated`` event.
    """

    smoothed_rtt: float | None
    "The smoothed round-trip time in seconds, or `None` before the first sample."

    min_rtt: float | None
    "The smallest round-trip time sample in seconds, or `None` before the first one."

    latest_rtt: float | None
    "The latest round-trip time sample in seconds, or `None` before the first one."

    rtt_variance: float | None
    "The round-trip time variation in seconds, or `None` before the first sample."

    congestion_window: int
    "The congestion window in bytes: how much data may be in flight."


class QuicConnectionState(Enum):
    FIRSTFLIGHT = 0
    CONNECTED = 1
    CLOSING = 2
    DRAINING = 3
    TERMINATED = 4


class QuicNetworkPath:
    def __init__(self, addr: NetworkAddress, is_validated: bool = False):
        self.addr: NetworkAddress = addr
        self.bytes_received: int = 0
        self.bytes_sent: int = 0
        self.is_validated: bool = is_validated
        self.local_challenge_sent: bool = False
        self.local_challenges: deque[bytes] = deque(maxlen=MAX_LOCAL_CHALLENGES)
        self.peer_cid: QuicConnectionId | None = None
        self.remote_challenges: deque[bytes] = deque()
        self.validation_deadline: float | None = None

    def can_send(self, size: int) -> bool:
        return self.is_validated or (self.bytes_sent + size) <= 3 * self.bytes_received


@dataclass
class QuicReceiveContext:
    epoch: tls.Epoch
    host_cid: bytes
    network_path: QuicNetworkPath
    quic_logger_frames: list[Any] | None
    time: float
    version: int | None


QuicTokenHandler = Callable[[bytes], None]

END_STATES = frozenset(
    [
        QuicConnectionState.CLOSING,
        QuicConnectionState.DRAINING,
        QuicConnectionState.TERMINATED,
    ]
)


class QuicConnection:
    """
    A QUIC connection.

    The state machine is driven by three kinds of sources:

    - the API user requesting data to be send out (see :meth:`connect`,
      :meth:`reset_stream`, :meth:`send_ping`, :meth:`send_datagram_frame`
      and :meth:`send_stream_data`)
    - data being received from the network (see :meth:`receive_datagram`)
    - a timer firing (see :meth:`handle_timer`)

    :param configuration: The QUIC configuration to use.
    :raises ~aioquic.quic.exceptions.ConnectionConfigurationError:
        If the configuration or arguments are invalid.
    """

    def __init__(
        self,
        *,
        configuration: QuicConfiguration,
        original_destination_connection_id: bytes | None = None,
        retry_source_connection_id: bytes | None = None,
        session_ticket_fetcher: tls.SessionTicketFetcher | None = None,
        session_ticket_handler: tls.SessionTicketHandler | None = None,
        token_handler: QuicTokenHandler | None = None,
    ) -> None:
        if (
            configuration.max_datagram_size is not None
            and configuration.max_datagram_size < SMALLEST_MAX_DATAGRAM_SIZE
        ):
            raise ConnectionConfigurationError(
                "The smallest allowed maximum datagram size is "
                f"{SMALLEST_MAX_DATAGRAM_SIZE} bytes"
            )
        # The idle timeout is advertised in milliseconds, and an advertised 0
        # would tell the peer we have no idle timeout (RFC 9000 section 18.2).
        if not (
            math.isfinite(configuration.idle_timeout)
            and 1 <= int(configuration.idle_timeout * 1000) <= UINT_VAR_MAX
        ):
            raise ConnectionConfigurationError(
                "The idle timeout must be between 0.001 and "
                f"{UINT_VAR_MAX // 1000} seconds"
            )
        if configuration.is_client:
            if original_destination_connection_id is not None:
                raise ConnectionConfigurationError(
                    "Cannot set original_destination_connection_id for a client"
                )
            if retry_source_connection_id is not None:
                raise ConnectionConfigurationError(
                    "Cannot set retry_source_connection_id for a client"
                )
        else:
            if token_handler is not None:
                raise ConnectionConfigurationError(
                    "Cannot set `token_handler` for a server"
                )
            if configuration.token != b"":
                raise ConnectionConfigurationError(
                    "Cannot set `configuration.token` for a server"
                )
            if configuration.certificate is None:
                raise ConnectionConfigurationError(
                    "SSL certificate is required for a server"
                )
            if configuration.private_key is None:
                raise ConnectionConfigurationError(
                    "SSL private key is required for a server"
                )
            if original_destination_connection_id is None:
                raise ConnectionConfigurationError(
                    "original_destination_connection_id is required for a server"
                )

        # configuration
        self._configuration = configuration
        self._is_client = configuration.is_client

        self._ack_delay = K_GRANULARITY
        self._ack_eliciting_sent_since_receipt = False
        self._close_at: float | None = None
        self._close_event: events.ConnectionTerminated | None = None
        self._connect_called = False
        self._cryptos: dict[tls.Epoch, CryptoPair] = {}
        self._cryptos_initial: dict[int, CryptoPair] = {}
        self._crypto_buffers: dict[tls.Epoch, BufferWriter] = {}
        self._crypto_frame_type: int | None = None
        self._crypto_packet_time = 0.0
        self._crypto_packet_version: int | None = None
        self._crypto_receive_epoch = tls.Epoch.INITIAL
        self._crypto_retransmitted = False
        self._crypto_streams: dict[tls.Epoch, QuicStream] = {}
        self._events: deque[events.QuicEvent] = deque()
        self._handshake_complete = False
        self._handshake_confirmed = False
        self._handshake_deadline: float | None = None
        self._host_cids = [
            QuicConnectionId(
                cid=os.urandom(configuration.connection_id_length),
                sequence_number=0,
                stateless_reset_token=os.urandom(16) if not self._is_client else None,
                was_issued=True,
                was_sent=True,
            )
        ]
        self.host_cid = self._host_cids[0].cid
        self._host_cid_seq = 1
        self._key_update_pending = False
        self._local_ack_delay_exponent = 3
        self._local_active_connection_id_limit = 8
        self._local_initial_source_connection_id = self._host_cids[0].cid
        self._local_max_data = Limit(
            frame_type=QuicFrameType.MAX_DATA,
            name="max_data",
            value=configuration.max_data,
        )
        self._local_max_data_consumed = 0
        self._local_max_data_window = configuration.max_data
        self._local_max_stream_data_bidi_local = configuration.max_stream_data
        self._local_max_stream_data_bidi_remote = configuration.max_stream_data
        self._local_max_stream_data_uni = configuration.max_stream_data
        self._local_max_streams_bidi = Limit(
            frame_type=QuicFrameType.MAX_STREAMS_BIDI,
            name="max_streams_bidi",
            value=128,
        )
        self._local_max_streams_uni = Limit(
            frame_type=QuicFrameType.MAX_STREAMS_UNI, name="max_streams_uni", value=128
        )
        self._local_next_stream_id_bidi = 0 if self._is_client else 1
        self._local_next_stream_id_uni = 2 if self._is_client else 3
        self._loss_at: float | None = None
        self._manual_flow_control = False
        self._max_datagram_size = (
            configuration.max_datagram_size or SMALLEST_MAX_DATAGRAM_SIZE
        )
        self._network_paths: list[QuicNetworkPath] = []
        self._pacing_at: float | None = None
        self._packet_number = 0
        self._path_mtu_discovery_enabled = False
        self._peer_cid = QuicConnectionId(
            cid=os.urandom(configuration.connection_id_length), sequence_number=None
        )
        self._peer_cid_available: list[QuicConnectionId] = []
        self._peer_cid_sequence_numbers: set[int] = set([0])
        self._peer_retire_prior_to = 0
        self._peer_token = configuration.token
        self._pending_server_transport_parameters: QuicTransportParameters | None = None
        self._quic_logger: QuicLoggerTrace | None = None
        self._remote_ack_delay_exponent = 3
        self._remote_active_connection_id_limit = 2
        self._remote_initial_source_connection_id: bytes | None = None
        self._remote_max_idle_timeout: float | None = None  # seconds
        self._remote_max_data = 0
        self._remote_max_data_used = 0
        self._remote_max_datagram_frame_size: int | None = None
        self._remote_max_stream_data_bidi_local = 0
        self._remote_max_stream_data_bidi_remote = 0
        self._remote_max_stream_data_uni = 0
        self._remote_max_streams_bidi = 0
        self._remote_max_streams_uni = 0
        # The default is the largest UDP payload (RFC 9000 section 18.2).
        self._remote_max_udp_payload_size = 65527
        self._remote_preferred_address: QuicPreferredAddress | None = None
        self._remote_reset_stream_at = False
        self._remote_transport_parameters: bytes | None = None
        self._remote_version_information: QuicVersionInformation | None = None
        self._retry_count = 0
        self._retry_source_connection_id = retry_source_connection_id
        self._spaces: dict[tls.Epoch, QuicPacketSpace] = {}
        self._spin_bit = False
        self._spin_highest_pn = 0
        self._state = QuicConnectionState.FIRSTFLIGHT
        self._streams: dict[int, QuicStream] = {}
        # The streams which may have something to send, in service order.
        self._streams_queue: dict[int, QuicStream] = {}
        self._streams_blocked_bidi: list[QuicStream] = []
        self._streams_blocked_uni: list[QuicStream] = []
        self._version: int | None = None
        self._version_negotiated_compatible = False
        self._version_negotiated_incompatible = False

        if self._is_client:
            self._original_destination_connection_id = self._peer_cid.cid
        else:
            self._original_destination_connection_id = (
                original_destination_connection_id
            )

        # logging
        self._logger = QuicConnectionAdapter(
            logger, {"id": dump_cid(self._original_destination_connection_id)}
        )
        if configuration.quic_logger:
            self._quic_logger = configuration.quic_logger.start_trace(
                is_client=configuration.is_client,
                odcid=self._original_destination_connection_id,
            )

        # loss recovery
        self._loss = QuicPacketRecovery(
            congestion_control_algorithm=configuration.congestion_control_algorithm,
            initial_rtt=configuration.initial_rtt,
            max_datagram_size=self._max_datagram_size,
            peer_completed_address_validation=not self._is_client,
            quic_logger=self._quic_logger,
            send_probe=self._send_probe,
            logger=self._logger,
        )

        # things to send
        self._close_pending = False
        self._datagrams_pending: deque[bytes] = deque()
        self._handshake_done_pending = False
        self._ping_pending: list[int] = []
        # The next datagrams must be ACK-eliciting and may exceed the congestion
        # window; cleared once a probe is written.
        self._probe_pending = False
        # A PTO asked for a second probe datagram, built after the first is sent.
        self._second_probe_pending = False
        self._retire_connection_ids: list[int] = []
        self._streams_blocked_pending = False

        # callbacks
        self._session_ticket_fetcher = session_ticket_fetcher
        self._session_ticket_handler = session_ticket_handler
        self._token_handler = token_handler

        # frame handlers
        self.__frame_handlers = {
            0x00: (self._handle_padding_frame, EPOCHS("IH01")),
            0x01: (self._handle_ping_frame, EPOCHS("IH01")),
            0x02: (self._handle_ack_frame, EPOCHS("IH1")),
            0x03: (self._handle_ack_frame, EPOCHS("IH1")),
            0x04: (self._handle_reset_stream_frame, EPOCHS("01")),
            0x05: (self._handle_stop_sending_frame, EPOCHS("01")),
            0x06: (self._handle_crypto_frame, EPOCHS("IH1")),
            0x07: (self._handle_new_token_frame, EPOCHS("1")),
            0x08: (self._handle_stream_frame, EPOCHS("01")),
            0x09: (self._handle_stream_frame, EPOCHS("01")),
            0x0A: (self._handle_stream_frame, EPOCHS("01")),
            0x0B: (self._handle_stream_frame, EPOCHS("01")),
            0x0C: (self._handle_stream_frame, EPOCHS("01")),
            0x0D: (self._handle_stream_frame, EPOCHS("01")),
            0x0E: (self._handle_stream_frame, EPOCHS("01")),
            0x0F: (self._handle_stream_frame, EPOCHS("01")),
            0x10: (self._handle_max_data_frame, EPOCHS("01")),
            0x11: (self._handle_max_stream_data_frame, EPOCHS("01")),
            0x12: (self._handle_max_streams_bidi_frame, EPOCHS("01")),
            0x13: (self._handle_max_streams_uni_frame, EPOCHS("01")),
            0x14: (self._handle_data_blocked_frame, EPOCHS("01")),
            0x15: (self._handle_stream_data_blocked_frame, EPOCHS("01")),
            0x16: (self._handle_streams_blocked_frame, EPOCHS("01")),
            0x17: (self._handle_streams_blocked_frame, EPOCHS("01")),
            0x18: (self._handle_new_connection_id_frame, EPOCHS("01")),
            0x19: (self._handle_retire_connection_id_frame, EPOCHS("01")),
            0x1A: (self._handle_path_challenge_frame, EPOCHS("01")),
            0x1B: (self._handle_path_response_frame, EPOCHS("01")),
            0x1C: (self._handle_connection_close_frame, EPOCHS("IH01")),
            0x1D: (self._handle_connection_close_frame, EPOCHS("01")),
            0x1E: (self._handle_handshake_done_frame, EPOCHS("1")),
            0x24: (self._handle_reset_stream_frame, EPOCHS("01")),
            0x30: (self._handle_datagram_frame, EPOCHS("01")),
            0x31: (self._handle_datagram_frame, EPOCHS("01")),
        }

    @property
    def configuration(self) -> QuicConfiguration:
        return self._configuration

    @property
    def original_destination_connection_id(self) -> bytes:
        return self._original_destination_connection_id

    def acknowledge_stream_data(self, stream_id: int, size: int) -> None:
        """
        Inform the connection that the stream's owner has processed some received
        data, so that its flow control credit can be handed back to the peer.

        This method requires manual flow control, see
        :meth:`enable_manual_flow_control`. Every byte of
        :class:`~aioquic.quic.events.StreamDataReceived` events must be
        acknowledged, including on streams which were reset or have finished,
        otherwise the connection runs out of credit.

        .. aioquic_transmit::

        :param stream_id: The stream's ID.
        :param size: The number of bytes processed.
        :raises ~aioquic.quic.exceptions.OutOfRangeError:
            If the stream ID is out of range or the size is negative.
        :raises ~aioquic.quic.exceptions.ConnectionStateError:
            If manual flow control is not enabled.
        """
        validate_stream_id(stream_id)
        if size < 0:
            raise OutOfRangeError("Size must not be negative")
        if not self._manual_flow_control:
            raise ConnectionStateError(
                "Cannot acknowledge stream data without manual flow control"
            )

        # Once the stream is discarded, only the connection's credit remains.
        stream = self._streams.get(stream_id)
        if stream is not None:
            stream.max_stream_data_local_consumed += size
            self._queue_stream(stream)
        self._local_max_data_consumed += size

    def can_send_stream_data(self, stream_id: int) -> bool:
        """
        Return `True` if :meth:`send_stream_data` can send data on the given
        stream.

        This is not the case for the peer's unidirectional streams and for the
        streams the peer has not opened, nor once a stream was ended by
        :meth:`send_stream_data`, reset by :meth:`reset_stream` or
        :meth:`reset_stream_at`, or stopped by the peer with a STOP_SENDING
        frame.

        :param stream_id: The stream's ID.
        :raises ~aioquic.quic.exceptions.OutOfRangeError:
            If the stream ID is out of range.
        """
        validate_stream_id(stream_id)

        if not self._stream_can_send(stream_id) or self._stream_is_discarded(stream_id):
            return False
        stream = self._streams.get(stream_id)
        if stream is None:
            return stream_is_client_initiated(stream_id) == self._is_client
        return not stream.sender.is_ended

    def change_connection_id(self) -> None:
        """
        Switch to the next available connection ID and retire
        the previous one.

        .. aioquic_transmit::
        """
        if self._peer_cid_available:
            # retire previous CID
            self._retire_peer_cid(self._peer_cid)

            # assign new CID
            self._consume_peer_cid()

    def close(
        self,
        error_code: int = QuicErrorCode.NO_ERROR,
        frame_type: int | None = None,
        reason_phrase: str = "",
    ) -> None:
        """
        Close the connection.

        .. aioquic_transmit::

        :param error_code: An error code indicating why the connection is
                           being closed.
        :param reason_phrase: A human-readable explanation of why the
                              connection is being closed.
        :raises ~aioquic.quic.exceptions.OutOfRangeError:
            If the error code or frame type is out of range, or the reason phrase
            cannot be encoded as UTF-8.
        """
        validate_error_code(error_code)
        if frame_type is not None:
            validate_frame_type(frame_type)
        validate_reason_phrase(reason_phrase)

        if self._close_event is None and self._state not in END_STATES:
            self._close_event = events.ConnectionTerminated(
                error_code=error_code,
                frame_type=frame_type,
                reason_phrase=reason_phrase,
            )
            self._close_pending = True

    def connect(self, addr: NetworkAddress, now: float) -> None:
        """
        Initiate the TLS handshake.

        This method can only be called for clients and a single time.

        .. aioquic_transmit::

        :param addr: The network address of the remote peer.
        :param now: The current time.
        :raises ~aioquic.quic.exceptions.ConnectionStateError:
            If the connection is a server's, or this method was already called.
        """
        if not self._is_client or self._connect_called:
            raise ConnectionStateError(
                "connect() can only be called for clients and a single time"
            )
        self._connect_called = True

        self._network_paths = [QuicNetworkPath(addr, is_validated=True)]
        if self._configuration.original_version is not None:
            self._version = self._configuration.original_version
        else:
            self._version = self._configuration.supported_versions[0]
        self._connect(now=now)

    def datagrams_to_send(self, now: float) -> list[tuple[bytes, NetworkAddress]]:
        """
        Return a list of `(data, addr)` tuples of datagrams which need to be
        sent, and the network address to which they need to be sent.

        After calling this method call :meth:`get_timer` to know when the next
        timer needs to be set.

        :param now: The current time.
        """
        if self._state in END_STATES:
            return []

        # Without a network path, such as on a server before it accepts an INITIAL
        # packet, nothing can be sent and a close needs no closing period (RFC 9000
        # section 10.2.3).
        if not self._network_paths:
            if self._close_pending:
                self._close_end()
            return []

        network_path = self._network_paths[0]

        datagrams = self._build_datagrams(network_path=network_path, now=now)

        # A PTO sends a second probe with the data of the oldest packet in
        # flight, which is the first probe if nothing else is, unless the first
        # one had no data or took two datagrams (RFC 9002 section 6.2.4). Scheduling it
        # declares that packet lost, so it is skipped when the anti-amplification
        # limit leaves no room for a probe.
        if (
            self._second_probe_pending
            and not self._probe_pending
            and self._state not in END_STATES
        ):
            self._second_probe_pending = False
            _, probe_blocked = self._amplification_blocked_timers()
            if len(datagrams) < 2 and not probe_blocked:
                self._loss.reschedule_data(now=now)
                datagrams += self._build_datagrams(network_path=network_path, now=now)

        if self._handshake_complete and self._state not in END_STATES:
            # RFC 9000 section 9.6.1 says that once the handshake is confirmed, the
            # client should validate the server's preferred address.
            if (
                self._is_client
                and self._handshake_confirmed
                and self._remote_preferred_address is not None
            ):
                self._probe_preferred_address()

            # Send probing frames on the other paths, which need a connection ID
            # of their own, see RFC 9000 section 9.5. Without a spare connection
            # ID, nothing can be sent on a path.
            for probe_path in self._network_paths[1:]:
                if probe_path.remote_challenges or not (
                    probe_path.is_validated or probe_path.local_challenge_sent
                ):
                    if probe_path.peer_cid is None and self._peer_cid_available:
                        probe_path.peer_cid = self._peer_cid_available.pop(0)
                    if probe_path.peer_cid is not None:
                        datagrams += self._send_probing_frames(
                            network_path=probe_path, now=now
                        )

        return datagrams

    def enable_path_mtu_discovery(self) -> None:
        """
        Search for the largest datagrams the network path can carry, and send
        datagrams of that size.

        Only call this if the UDP socket sets the Don't Fragment bit and never
        fragments datagrams itself. Otherwise datagrams which are too large for
        the path may still reach the peer, as fragments.

        Until the handshake is confirmed, datagrams have at most 1200 bytes. The
        search then goes up to the configuration's `max_datagram_size`, and starts
        again when the connection migrates to another path.
        """
        if not self._path_mtu_discovery_enabled:
            self._path_mtu_discovery_enabled = True
            self._set_max_datagram_size(SMALLEST_MAX_DATAGRAM_SIZE)

    def get_datagram_frame_capacity(self) -> int | None:
        """
        Return the largest payload which fits in a DATAGRAM frame, or `None` if
        no DATAGRAM frame can be sent.

        The value can change during the connection.
        """
        if self._remote_max_datagram_frame_size is None:
            return None

        # DATAGRAM frames cannot be fragmented (RFC 9221 section 5). Assume the
        # longest connection ID, as the peer can switch to a longer one.
        max_frame_size = min(
            self._remote_max_datagram_frame_size,
            self._max_datagram_size
            - 1
            - CONNECTION_ID_MAX_SIZE
            - PACKET_NUMBER_SEND_SIZE
            - self._cryptos[tls.Epoch.ONE_RTT].aead_tag_size,
        )

        # Even an empty payload needs the frame type and length.
        if max_frame_size < 2:
            return None
        size = max_frame_size - 2
        while 1 + size_uint_var(size) + size > max_frame_size:
            size -= 1
        return size

    def enable_manual_flow_control(self) -> None:
        """
        Extend flow control credit only for received data which the stream's owner
        acknowledges with :meth:`acknowledge_stream_data`.

        By default, credit is extended as soon as data is delivered in a
        :class:`~aioquic.quic.events.StreamDataReceived` event. With manual flow
        control, the owner can leave the peer without credit until it has processed
        the data.
        """
        if self._manual_flow_control:
            return
        self._manual_flow_control = True

        for stream in self._streams.values():
            stream.max_stream_data_local_consumed = stream.receiver.starting_offset()
        for event in self._events:
            if isinstance(event, events.StreamDataReceived):
                stream = self._streams.get(event.stream_id)
                if stream is not None:
                    stream.max_stream_data_local_consumed -= len(event.data)
                self._local_max_data_consumed -= len(event.data)

    def get_next_available_stream_id(self, is_unidirectional: bool = False) -> int:
        """
        Return the stream ID for the next stream created by this endpoint.
        """
        if is_unidirectional:
            return self._local_next_stream_id_uni
        else:
            return self._local_next_stream_id_bidi

    def get_peer_address(self) -> NetworkAddress | None:
        """
        Return the peer address to which datagrams are currently sent, or `None`
        if none is known yet.

        This address can change during the connection's lifetime when either
        endpoint migrates, see RFC 9000 section 9.
        """
        if self._network_paths:
            return self._network_paths[0].addr
        return None

    def get_statistics(self) -> QuicConnectionStatistics:
        """
        Return statistics about the connection's current network path.

        The round-trip times are measured as described in RFC 9002 section 5.
        """
        loss = self._loss
        if not loss._rtt_initialized:
            return QuicConnectionStatistics(
                smoothed_rtt=None,
                min_rtt=None,
                latest_rtt=None,
                rtt_variance=None,
                congestion_window=loss.congestion_window,
            )
        return QuicConnectionStatistics(
            smoothed_rtt=loss._rtt_smoothed,
            min_rtt=loss._rtt_min,
            latest_rtt=loss._rtt_latest,
            rtt_variance=loss._rtt_variance,
            congestion_window=loss.congestion_window,
        )

    def get_timer(self) -> float | None:
        """
        Return the time at which the timer should fire or None if no timer is needed.
        """
        timer_at = self._close_at
        if self._state not in END_STATES:
            if self._network_paths and not self._network_paths[0].is_validated:
                ack_blocked, probe_blocked = self._amplification_blocked_timers()
            else:
                ack_blocked = probe_blocked = False

            # ack timer
            if not ack_blocked:
                for space in self._loss.spaces:
                    if space.ack_at is not None and space.ack_at < timer_at:
                        timer_at = space.ack_at

            # loss detection timer
            self._loss_at = self._loss.get_loss_detection_time(
                amplification_limited=probe_blocked
            )
            if self._loss_at is not None and self._loss_at < timer_at:
                timer_at = self._loss_at

            # pacing timer
            if self._pacing_at is not None and self._pacing_at < timer_at:
                timer_at = self._pacing_at

            # Path validation timer.
            deadline = self._path_validation_deadline()
            if deadline is not None and deadline < timer_at:
                timer_at = deadline

            # Handshake timer.
            if (
                self._handshake_deadline is not None
                and not self._handshake_complete
                and self._handshake_deadline < timer_at
            ):
                timer_at = self._handshake_deadline

        return timer_at

    def handle_timer(self, now: float) -> None:
        """
        Handle the timer.

        .. aioquic_transmit::

        :param now: The current time.
        """
        # No timer runs before the connection starts or once it has terminated.
        if self._close_at is None:
            return

        # end of closing period or idle timeout
        if now >= self._close_at:
            if self._close_event is None:
                self._close_event = events.ConnectionTerminated(
                    error_code=QuicErrorCode.INTERNAL_ERROR,
                    frame_type=QuicFrameType.PADDING,
                    reason_phrase="Idle timeout",
                )
            self._close_end()
            return

        # Handshake timeout.
        if (
            self._handshake_deadline is not None
            and not self._handshake_complete
            and self._state not in END_STATES
            and now >= self._handshake_deadline
        ):
            if self._close_event is None:
                self._close_event = events.ConnectionTerminated(
                    error_code=QuicErrorCode.INTERNAL_ERROR,
                    frame_type=QuicFrameType.PADDING,
                    reason_phrase="Handshake timeout",
                )
            self._close_end()
            return

        # loss detection timeout
        if self._loss_at is not None and now >= self._loss_at:
            self._logger.debug("Loss detection triggered")
            self._loss.on_loss_detection_timeout(now=now)

        # Path validation timeout.
        deadline = self._path_validation_deadline()
        if deadline is not None and now >= deadline:
            self._abandon_path_validation()

    def is_closing(self) -> bool:
        """
        Return `True` if the connection is closing or closed.

        This is the case as soon as :meth:`close` is called, or once the
        connection is closed by the peer, an error or the idle timeout.
        """
        return self._close_pending or self._state in END_STATES

    def next_event(self) -> events.QuicEvent | None:
        """
        Retrieve the next event from the event buffer.

        Returns `None` if there are no buffered events.
        """
        try:
            return self._events.popleft()
        except IndexError:
            return None

    def _idle_timeout(self) -> float:
        # RFC 9000 section 10.1

        # Start with our local timeout.
        idle_timeout = self._configuration.idle_timeout
        if self._remote_max_idle_timeout is not None:
            # Our peer has a preference too, so pick the smaller timeout.
            idle_timeout = min(idle_timeout, self._remote_max_idle_timeout)
        # But not too small!
        return max(idle_timeout, 3 * self._loss.get_probe_timeout())

    def receive_datagram(self, data: bytes, addr: NetworkAddress, now: float) -> None:
        """
        Handle an incoming datagram.

        .. aioquic_transmit::

        :param data: The datagram which was received.
        :param addr: The network address from which the datagram was received.
        :param now: The current time.
        """
        payload_length = len(data)

        # stop handling packets when closing
        if self._state in END_STATES:
            return

        # log datagram
        if self._quic_logger is not None:
            self._quic_logger.log_event(
                name="quic:udp_datagrams_received",
                data={"count": 1, "raw": [{"length": payload_length}]},
            )

        # RFC 9000 section 9 requires clients to discard packets from an unknown
        # server address.
        if self._is_client and all(path.addr != addr for path in self._network_paths):
            if self._quic_logger is not None:
                self._quic_logger.log_event(
                    name="quic:packet_dropped",
                    data={
                        "details": {"reason": "unknown_server_address"},
                        "trigger": "rejected",
                        "raw": {"length": payload_length},
                    },
                )
            return

        # For anti-amplification purposes, servers need to keep track of the
        # amount of data received on unvalidated network paths. We must count the
        # entire datagram size regardless of whether packets are processed or
        # dropped.
        #
        # This is particularly important when talking to clients who pad
        # datagrams containing INITIAL packets by appending bytes after the
        # long-header packets, which is legitimate behaviour.
        #
        # https://datatracker.ietf.org/doc/html/rfc9000#section-8.1
        network_path = self._find_network_path(addr)
        if not network_path.is_validated:
            network_path.bytes_received += payload_length

        if self._is_stateless_reset(data, network_path):
            self._receive_stateless_reset(payload_length=payload_length, now=now)
            return

        # For servers, arm the idle timeout on the first datagram and limit the
        # time the client has to complete the handshake (RFC 9000 section 21.6).
        if self._close_at is None:
            self._close_at = now + self._idle_timeout()
            self._handshake_deadline = now + 10.0

        buf = Buffer(data=data)
        while not buf.eof():
            start_off = buf.tell()

            # Zero bytes after a packet are padding, which RFC 9000 section 14.1
            # allows for datagrams carrying INITIAL packets. They are not a
            # packet, so stop without logging a drop.
            if (
                start_off
                and data[start_off] == 0
                and data.count(0, start_off) == payload_length - start_off
            ):
                return

            try:
                header = pull_quic_header(
                    buf, host_cid_length=self._configuration.connection_id_length
                )
            except ValueError:
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_dropped",
                        data={
                            "details": {"reason": "header_parse_error"},
                            "trigger": "invalid",
                            "raw": {"length": buf.capacity - start_off},
                        },
                    )
                return

            # RFC 9000 section 14.1 requires servers to drop all initial packets
            # contained in a datagram smaller than 1200 bytes.
            if (
                not self._is_client
                and header.packet_type == QuicPacketType.INITIAL
                and payload_length < SMALLEST_MAX_DATAGRAM_SIZE
            ):
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_dropped",
                        data={
                            "details": {"reason": "initial_packet_datagram_too_small"},
                            "trigger": "invalid",
                            "raw": {"length": header.packet_length},
                        },
                    )
                return

            # Check destination CID matches, except on a client's INITIAL and 0-RTT
            # packets, which can use the CID it chose (RFC 9000 section 7.2).
            destination_cid_seq: int | None = None
            for connection_id in self._host_cids:
                if header.destination_cid == connection_id.cid:
                    destination_cid_seq = connection_id.sequence_number
                    break
            if destination_cid_seq is None and (
                self._is_client
                or header.packet_type
                not in (QuicPacketType.INITIAL, QuicPacketType.ZERO_RTT)
            ):
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_dropped",
                        data={
                            "trigger": "connection_unknown",
                            "raw": {"length": header.packet_length},
                        },
                    )
                return

            # Handle version negotiation packet.
            if header.packet_type == QuicPacketType.VERSION_NEGOTIATION:
                self._receive_version_negotiation_packet(header=header, now=now)
                return

            # Check long header packet protocol version.
            if (
                header.version is not None
                and header.version not in self._configuration.supported_versions
            ):
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_dropped",
                        data={
                            "trigger": "unsupported",
                            "raw": {"length": header.packet_length},
                        },
                    )
                return

            # Handle retry packet.
            if header.packet_type == QuicPacketType.RETRY:
                self._receive_retry_packet(
                    header=header,
                    packet_without_tag=buf.data_slice(
                        start_off, buf.tell() - RETRY_INTEGRITY_TAG_SIZE
                    ),
                    now=now,
                )
                return

            # RFC 9000 section 7.2 requires clients to discard packets whose Source
            # Connection ID differs from the one in the first valid server packet.
            if (
                self._is_client
                and header.packet_type != QuicPacketType.ONE_RTT
                and self._remote_initial_source_connection_id is not None
                and header.source_cid != self._remote_initial_source_connection_id
            ):
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_dropped",
                        data={
                            "details": {"reason": "unexpected_source_connection_id"},
                            "trigger": "invalid",
                            "raw": {"length": header.packet_length},
                        },
                    )
                buf.seek(start_off + header.packet_length)
                continue

            # Server initialization.
            if not self._is_client and self._state == QuicConnectionState.FIRSTFLIGHT:
                # Nothing can be decrypted until we have received an INITIAL packet.
                if header.packet_type != QuicPacketType.INITIAL:
                    if self._quic_logger is not None:
                        self._quic_logger.log_event(
                            name="quic:packet_dropped",
                            data={
                                "trigger": "key_unavailable",
                                "raw": {"length": header.packet_length},
                            },
                        )
                    return

                self._network_paths = [network_path]
                self._version = header.version
                self._initialize(header.destination_cid)

            # Determine crypto and packet space.
            epoch = get_epoch(header.packet_type)
            if epoch == tls.Epoch.INITIAL:
                crypto = self._cryptos_initial[header.version]
            else:
                crypto = self._cryptos[epoch]
            if epoch == tls.Epoch.ZERO_RTT:
                space = self._spaces[tls.Epoch.ONE_RTT]
            else:
                space = self._spaces[epoch]

            # decrypt packet
            encrypted_off = buf.tell() - start_off
            end_off = start_off + header.packet_length
            buf.seek(end_off)

            try:
                plain_header, plain_payload, packet_number = crypto.decrypt_packet(
                    data[start_off:end_off], encrypted_off, space.expected_packet_number
                )
            except KeyUnavailableError as exc:
                self._logger.debug(exc)
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_dropped",
                        data={
                            "trigger": "key_unavailable",
                            "raw": {"length": header.packet_length},
                        },
                    )

                # If a client receives HANDSHAKE or 1-RTT packets before it has
                # handshake keys, it can assume that the server's INITIAL was lost.
                if (
                    self._is_client
                    and epoch in (tls.Epoch.HANDSHAKE, tls.Epoch.ONE_RTT)
                    and self.tls.state == tls.State.CLIENT_EXPECT_SERVER_HELLO
                    and not self._crypto_retransmitted
                ):
                    self._loss.reschedule_data(now=now, speed_up_handshake=True)
                    self._crypto_retransmitted = True
                continue
            except CryptoError as exc:
                self._logger.debug(exc)
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_dropped",
                        data={
                            "trigger": "decryption_failure",
                            "raw": {"length": header.packet_length},
                        },
                    )
                continue

            # RFC 9000 section 12.3 requires discarding duplicate packets.
            if packet_number in space.received_packets:
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_dropped",
                        data={
                            "trigger": "duplicate",
                            "raw": {"length": header.packet_length},
                        },
                    )
                continue

            # check reserved bits
            if header.packet_type == QuicPacketType.ONE_RTT:
                reserved_mask = 0x18
            else:
                reserved_mask = 0x0C
            if plain_header[0] & reserved_mask:
                self.close(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=QuicFrameType.PADDING,
                    reason_phrase="Reserved bits must be zero",
                )
                return

            # log packet
            quic_logger_frames: list[dict] | None = None
            if self._quic_logger is not None:
                quic_logger_frames = []
                self._quic_logger.log_event(
                    name="quic:packet_received",
                    data={
                        "frames": quic_logger_frames,
                        "header": {
                            "packet_number": packet_number,
                            "packet_type": self._quic_logger.packet_type(
                                header.packet_type
                            ),
                            "dcid": dump_cid(header.destination_cid),
                            "scid": dump_cid(header.source_cid),
                        },
                        "raw": {"length": header.packet_length},
                    },
                )

            # raise expected packet number
            if packet_number > space.expected_packet_number:
                space.expected_packet_number = packet_number + 1

            # discard initial keys and packet space
            if not self._is_client and epoch == tls.Epoch.HANDSHAKE:
                self._discard_epoch(tls.Epoch.INITIAL)

            # Servers must discard 0-RTT keys shortly after receiving a 1-RTT
            # packet, and may do so straight away (RFC 9001 section 4.9.3).
            if (
                not self._is_client
                and epoch == tls.Epoch.ONE_RTT
                and self._cryptos[tls.Epoch.ZERO_RTT].recv.is_valid()
            ):
                self._cryptos[tls.Epoch.ZERO_RTT].recv.teardown()

            # update state
            if self._peer_cid.sequence_number is None:
                self._peer_cid.cid = header.source_cid
                self._peer_cid.sequence_number = 0

            if self._state == QuicConnectionState.FIRSTFLIGHT:
                self._remote_initial_source_connection_id = header.source_cid
                self._set_state(QuicConnectionState.CONNECTED)

            # update spin bit
            if (
                header.packet_type == QuicPacketType.ONE_RTT
                and packet_number > self._spin_highest_pn
            ):
                spin_bit = get_spin_bit(plain_header[0])
                if self._is_client:
                    self._spin_bit = not spin_bit
                else:
                    self._spin_bit = spin_bit
                self._spin_highest_pn = packet_number

                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:spin_bit_updated",
                        data={"state": self._spin_bit},
                    )

            # handle payload
            context = QuicReceiveContext(
                epoch=epoch,
                host_cid=header.destination_cid,
                network_path=network_path,
                quic_logger_frames=quic_logger_frames,
                time=now,
                version=header.version,
            )
            try:
                is_ack_eliciting, is_probing = self._payload_received(
                    context, plain_payload
                )
            except QuicConnectionError as exc:
                self._logger.warning(exc)
                self.close(
                    error_code=exc.error_code,
                    frame_type=exc.frame_type,
                    reason_phrase=exc.reason_phrase,
                )
            if self._state in END_STATES or self._close_pending:
                return

            # update idle timeout
            self._close_at = now + self._idle_timeout()
            self._ack_eliciting_sent_since_receipt = False

            # Handle migration. Probing packets must not change the connection ID
            # used on the active path, as it would then be used to send to more
            # than one address, see RFC 9000 section 9.5.
            if (
                not self._is_client
                and not is_probing
                and context.host_cid != self.host_cid
                and epoch == tls.Epoch.ONE_RTT
            ):
                self._logger.debug(
                    "Peer switching to CID %s (%d)",
                    dump_cid(context.host_cid),
                    destination_cid_seq,
                )
                self.host_cid = context.host_cid

                # A path with a connection ID reserved for it uses that one once
                # promoted.
                if network_path.peer_cid is None:
                    self.change_connection_id()

            # update network path
            if not network_path.is_validated and epoch == tls.Epoch.HANDSHAKE:
                self._logger.debug(
                    "Network path %s validated by handshake", network_path.addr
                )
                network_path.is_validated = True
            if network_path not in self._network_paths:
                self._add_network_path(network_path)
            idx = self._network_paths.index(network_path)

            # Only clients initiate migration (RFC 9000 section 9). A client only
            # switches to a server address once it has validated it.
            if (
                not self._is_client
                and idx
                and not is_probing
                and packet_number > space.largest_received_packet
            ):
                self._logger.debug("Network path %s promoted", network_path.addr)
                self._promote_network_path(network_path)
                if network_path.peer_cid is not None:
                    self._use_reserved_peer_cid(network_path)

                # RFC 9000 section 9.3 requires validating the new peer address. A
                # challenge sent while the path was probed is not retransmitted, so
                # validation starts afresh.
                if not network_path.is_validated:
                    network_path.local_challenge_sent = False
                    network_path.validation_deadline = None

            # record packet as received
            if not space.discarded:
                if packet_number > space.largest_received_packet:
                    space.largest_received_packet = packet_number
                    space.largest_received_time = now
                space.ack_queue.add(packet_number)
                space.received_packets.add(packet_number)

                # Limit the number of ACK ranges by dropping the oldest one, whose
                # packets are all rejected as duplicates from now on (RFC 9000
                # section 13.2.3).
                if len(space.ack_queue) > MAX_ACK_RANGES:
                    space.ack_queue.shift()

                if is_ack_eliciting and space.ack_at is None:
                    space.ack_at = now + self._ack_delay

    def request_key_update(self) -> None:
        """
        Request an update of the encryption keys.

        If the handshake is not confirmed yet, the key update is deferred until
        it is.

        .. aioquic_transmit::
        """
        # An endpoint must not initiate a key update before the handshake is
        # confirmed.
        #
        # https://datatracker.ietf.org/doc/html/rfc9001#section-6.1
        if self._handshake_confirmed:
            self._cryptos[tls.Epoch.ONE_RTT].update_key()
        else:
            self._key_update_pending = True

    def reset_stream(self, stream_id: int, error_code: int) -> None:
        """
        Abruptly terminate the sending part of a stream.

        This method has no effect if a reset has already been triggered either by a
        call to :meth:`reset_stream` or by the reception of a STOP_SENDING frame, or
        if all the stream's data has already been acknowledged. After
        :meth:`reset_stream_at`, it keeps that call's error code and lowers the
        reliable size to zero.

        .. aioquic_transmit::

        :param stream_id: The stream's ID.
        :param error_code: An error code indicating why the stream is being reset.
        :raises ~aioquic.quic.exceptions.OutOfRangeError:
            If the stream ID or error code is out of range.
        :raises ~aioquic.quic.exceptions.StreamTypeError:
            If the stream is one of the peer's unidirectional streams.
        :raises ~aioquic.quic.exceptions.StreamStateError:
            If the peer has not opened the stream.
        """
        validate_stream_id(stream_id)
        validate_error_code(error_code)

        if self._stream_can_send(stream_id) and self._stream_is_discarded(stream_id):
            # The stream finished and its state was discarded, so there is nothing
            # to reset.
            return

        stream = self._get_or_create_stream_for_send(stream_id)
        stream.sender.reset(error_code=error_code)
        self._queue_stream(stream)

    def reset_stream_at(
        self, stream_id: int, error_code: int, reliable_size: int
    ) -> None:
        """
        Reset a stream after reliably delivering its prefix.

        .. warning::

            This method is experimental, as reliable stream resets are still an
            Internet-Draft (draft-ietf-quic-reliable-stream-reset). It could change
            or be removed in a future release.

        This method requires a completed handshake and a peer which supports reliable
        stream resets. It has no effect if all the stream's data has already been
        acknowledged.

        It can be called again with the same error code to reduce the reliable size,
        and has no effect if the reliable size is unchanged.

        .. aioquic_transmit::

        :param stream_id: The stream's ID.
        :param error_code: The application error code.
        :param reliable_size: The number of written bytes to deliver reliably.
        :raises ~aioquic.quic.exceptions.OutOfRangeError:
            If the stream ID, error code or reliable size is out of range.
        :raises ~aioquic.quic.exceptions.ConnectionStateError:
            If the handshake is not complete, or the peer does not support reliable
            stream resets.
        :raises ~aioquic.quic.exceptions.StreamTypeError:
            If the stream is one of the peer's unidirectional streams.
        :raises ~aioquic.quic.exceptions.StreamStateError:
            If the peer has not opened the stream, the call changes the error code or
            increases the reliable size, or the reliable size is beyond the data
            written.
        """
        validate_stream_id(stream_id)
        validate_error_code(error_code)
        validate_reliable_size(reliable_size)

        if not self._handshake_complete:
            raise ConnectionStateError(
                "Cannot reset a stream reliably before the handshake completes"
            )
        if not self._remote_reset_stream_at:
            raise ConnectionStateError(
                "Cannot reset a stream reliably without peer support"
            )
        if self._stream_can_send(stream_id) and self._stream_is_discarded(stream_id):
            # The stream finished and its state was discarded, so there is nothing
            # to reset.
            return
        stream = self._get_or_create_stream_for_send(stream_id)
        stream.sender.reset_at(error_code=error_code, reliable_size=reliable_size)
        self._queue_stream(stream)

    def send_ping(self, uid: int) -> None:
        """
        Send a PING frame to the peer.

        .. aioquic_transmit::

        :param uid: A unique ID for this PING.
        """
        self._ping_pending.append(uid)

    def send_datagram_frame(self, data: bytes) -> None:
        """
        Send a DATAGRAM frame.

        .. aioquic_transmit::

        :param data: The data to be sent.
        :raises ~aioquic.quic.exceptions.ConnectionStateError:
            If the peer does not accept datagrams, or is not known to yet.
        :raises ~aioquic.quic.exceptions.DatagramFrameCapacityError:
            If the data exceeds the capacity of a DATAGRAM frame.
        """
        capacity = self.get_datagram_frame_capacity()
        if capacity is None:
            raise ConnectionStateError(
                "Cannot send a datagram unless the peer accepts datagrams"
            )
        if len(data) > capacity:
            raise DatagramFrameCapacityError(
                f"Datagram of {len(data)} bytes exceeds the capacity of "
                f"{capacity} bytes"
            )
        self._datagrams_pending.append(data)

    def send_stream_data(
        self, stream_id: int, data: bytes, end_stream: bool = False
    ) -> None:
        """
        Send data on the specific stream.

        .. aioquic_transmit::

        :param stream_id: The stream's ID.
        :param data: The data to be sent.
        :param end_stream: If set to `True`, the FIN bit will be set.
        :raises ~aioquic.quic.exceptions.OutOfRangeError:
            If the stream ID is out of range.
        :raises ~aioquic.quic.exceptions.StreamTypeError:
            If the stream is one of the peer's unidirectional streams.
        :raises ~aioquic.quic.exceptions.StreamStateError:
            If sending on the stream has ended, or the peer has not opened it.
        """
        validate_stream_id(stream_id)

        stream = self._get_or_create_stream_for_send(stream_id)
        stream.sender.write(data, end_stream=end_stream)
        self._queue_stream(stream)

    def stop_stream(self, stream_id: int, error_code: int) -> None:
        """
        Request termination of the receiving part of a stream.

        This method has no effect if the stream has finished and its state has
        been discarded.

        .. aioquic_transmit::

        :param stream_id: The stream's ID.
        :param error_code: An error code indicating why the stream is being stopped.
        :raises ~aioquic.quic.exceptions.OutOfRangeError:
            If the stream ID or error code is out of range.
        :raises ~aioquic.quic.exceptions.StreamTypeError:
            If the stream is one of our unidirectional streams.
        :raises ~aioquic.quic.exceptions.StreamStateError:
            If the stream has not been opened yet.
        """
        validate_stream_id(stream_id)
        validate_error_code(error_code)

        if not self._stream_can_receive(stream_id):
            raise StreamTypeError(
                "Cannot stop receiving on a local-initiated unidirectional stream"
            )

        stream = self._streams.get(stream_id, None)
        if stream is None:
            if self._stream_is_discarded(stream_id):
                # The stream finished, so there is nothing to stop.
                return
            raise StreamStateError("Cannot stop receiving on an unknown stream")

        stream.receiver.stop(error_code)
        self._queue_stream(stream)

    # Private

    def _abandon_path_validation(self) -> None:
        """
        Abandon the validation of the active network path and revert to the last
        validated one.

        https://datatracker.ietf.org/doc/html/rfc9000#section-9.3.2
        """
        network_path = self._network_paths[0]
        self._logger.debug("Network path %s validation abandoned", network_path.addr)

        validated_path = next(
            (path for path in self._network_paths if path.is_validated), None
        )
        if validated_path is None:
            # Without a validated network path, the connection is closed silently.
            self._close_event = events.ConnectionTerminated(
                error_code=QuicErrorCode.NO_VIABLE_PATH,
                frame_type=QuicFrameType.PADDING,
                reason_phrase="No validated network path",
            )
            self._close_end()
            return

        self._logger.debug("Network path %s restored", validated_path.addr)
        self._network_paths.remove(network_path)
        self._promote_network_path(validated_path)

    def _alpn_handler(self, alpn_protocol: str) -> None:
        """
        Callback which is invoked by the TLS engine at most once, when the
        ALPN negotiation completes.
        """
        # A client must not send its 0-RTT data again if the server selects another
        # protocol than the session ticket's (RFC 9846 section 4.3.10).
        session_ticket = self._configuration.session_ticket
        if (
            self._is_client
            and session_ticket is not None
            and session_ticket.alpn_protocol != alpn_protocol
            and any(stream.sender.highest_offset for stream in self._streams.values())
        ):
            raise QuicConnectionError(
                error_code=QuicErrorCode.APPLICATION_ERROR,
                frame_type=self._crypto_frame_type,
                reason_phrase="0-RTT data was sent for another ALPN protocol",
            )

        # Notify the application.
        self._events.append(events.ProtocolNegotiated(alpn_protocol=alpn_protocol))

    def _amplification_blocked_timers(self) -> tuple[bool, bool]:
        """
        Return whether the anti-amplification limit leaves no room for an ACK,
        and whether it leaves no room for a probe, so that their timers are not
        armed until a datagram is received (RFC 9002 section 6.2.2.1).

        The ACK is sized as a 1-RTT one, as INITIAL and HANDSHAKE ACKs never wait
        for room: INITIAL packets arrive in datagrams of at least 1200 bytes, which
        leave room for their ACK, and HANDSHAKE packets validate the client's
        address.
        """
        packet_overhead = (
            1
            + len(self._peer_cid.cid)
            + PACKET_NUMBER_SEND_SIZE
            + self._cryptos[tls.Epoch.ONE_RTT].aead_tag_size
        )

        if self._handshake_complete:
            # Only a path the client migrated to is not validated. A probe on it
            # carries any due ACK, then a new PATH_CHALLENGE or older data.
            probe_size = packet_overhead + PATH_CHALLENGE_FRAME_CAPACITY
            if self._spaces[tls.Epoch.ONE_RTT].ack_at is not None:
                probe_size += ACK_FRAME_CAPACITY
        else:
            # A probe may carry INITIAL data, which needs a full datagram (RFC 9000
            # section 14.1), and the client keeps sending until its address is
            # validated (RFC 9002 section 6.2.2.1).
            probe_size = SMALLEST_MAX_DATAGRAM_SIZE

        network_path = self._network_paths[0]
        return (
            not network_path.can_send(packet_overhead + ACK_FRAME_CAPACITY),
            not network_path.can_send(probe_size),
        )

    def _assert_stream_can_receive(self, frame_type: int, stream_id: int) -> None:
        """
        Check the specified stream can receive data or raises a QuicConnectionError.
        """
        if not self._stream_can_receive(stream_id):
            raise QuicConnectionError(
                error_code=QuicErrorCode.STREAM_STATE_ERROR,
                frame_type=frame_type,
                reason_phrase="Stream is send-only",
            )

    def _assert_stream_can_send(self, frame_type: int, stream_id: int) -> None:
        """
        Check the specified stream can send data or raises a QuicConnectionError.
        """
        if not self._stream_can_send(stream_id):
            raise QuicConnectionError(
                error_code=QuicErrorCode.STREAM_STATE_ERROR,
                frame_type=frame_type,
                reason_phrase="Stream is receive-only",
            )

    def _build_datagrams(
        self, network_path: QuicNetworkPath, now: float
    ) -> list[tuple[bytes, NetworkAddress]]:
        """
        Build and register the datagrams to send on the main network path.
        """
        # Probe first, as application data can use up the congestion window. Probes are
        # subject to congestion control too (RFC 9000 section 14.4).
        ret = []
        mtu_probe_size = self._next_mtu_probe_size(network_path=network_path, now=now)
        if (
            mtu_probe_size is not None
            and self._loss.bytes_in_flight + mtu_probe_size
            <= self._loss.congestion_window
            and self._loss._pacer.next_send_time(now=now) is None
        ):
            ret = self._send_mtu_probe(
                network_path=network_path, now=now, size=mtu_probe_size
            )
            mtu_probe_size = None

        # build datagrams
        builder = QuicPacketBuilder(
            host_cid=self.host_cid,
            is_client=self._is_client,
            max_datagram_size=self._max_datagram_size,
            packet_number=self._packet_number,
            peer_cid=self._peer_cid.cid,
            peer_token=self._peer_token,
            quic_logger=self._quic_logger,
            spin_bit=self._spin_bit,
            version=self._version,
        )
        if self._close_pending:
            epoch_packet_types = []
            if not self._handshake_confirmed:
                epoch_packet_types += [
                    (tls.Epoch.INITIAL, QuicPacketType.INITIAL),
                    (tls.Epoch.HANDSHAKE, QuicPacketType.HANDSHAKE),
                ]
            epoch_packet_types.append((tls.Epoch.ONE_RTT, QuicPacketType.ONE_RTT))
            for epoch, packet_type in epoch_packet_types:
                crypto = self._cryptos[epoch]
                if crypto.send.is_valid():
                    builder.start_packet(packet_type, crypto)
                    self._write_connection_close_frame(
                        builder=builder,
                        epoch=epoch,
                        error_code=self._close_event.error_code,
                        frame_type=self._close_event.frame_type,
                        reason_phrase=self._close_event.reason_phrase,
                    )
            self._logger.info(
                "Connection close sent (code 0x%X, reason %s)",
                self._close_event.error_code,
                self._close_event.reason_phrase,
            )
            self._close_pending = False
            self._close_begin(is_initiator=True, now=now)
        else:
            # Only pacing holding back this attempt sets the pacing time, so that an
            # older one cannot stay in the past when something else holds it back,
            # such as the anti-amplification limit (RFC 9002 section 7.7).
            self._pacing_at = None

            # congestion control
            builder.max_flight_bytes = (
                self._loss.congestion_window - self._loss.bytes_in_flight
            )
            # Keep the room an MTU probe is waiting for, unless the congestion window
            # is too small for it.
            if (
                mtu_probe_size is not None
                and builder.max_flight_bytes
                < mtu_probe_size
                <= self._loss.congestion_window
            ):
                builder.max_flight_bytes = 0
            # RFC 9002 section 7 only lets probes exceed the congestion window.
            # Deviate from it for stranded HANDSHAKE data, which would otherwise
            # deadlock the handshake until the idle timeout.
            if (
                self._probe_pending or self._handshake_data_stranded()
            ) and builder.max_flight_bytes < self._max_datagram_size:
                builder.max_flight_bytes = self._max_datagram_size

            # limit data on un-validated network paths
            if not network_path.is_validated:
                builder.max_total_bytes = (
                    network_path.bytes_received * 3 - network_path.bytes_sent
                )

            try:
                if not self._handshake_confirmed:
                    for epoch in [tls.Epoch.INITIAL, tls.Epoch.HANDSHAKE]:
                        self._write_handshake(builder, epoch, now)
                self._write_application(builder, network_path, now)
            except QuicPacketBuilderStop:
                pass

        # Without data to send, a PTO only sends a single PING (RFC 9002 section
        # 6.2.4).
        if not (self._probe_pending or builder.has_data):
            self._second_probe_pending = False

        ret += self._flush_builder(
            builder=builder,
            network_path=network_path,
            peer_cid=self._peer_cid.cid,
            now=now,
        )

        return ret

    def _consume_peer_cid(self) -> None:
        """
        Update the destination connection ID by taking the next
        available connection ID provided by the peer.
        """

        self._peer_cid = self._peer_cid_available.pop(0)
        self._logger.debug(
            "Switching to CID %s (%d)",
            dump_cid(self._peer_cid.cid),
            self._peer_cid.sequence_number,
        )

        # RFC 9000 section 17.4 requires resetting the spin value when changing
        # the connection ID used on a network path.
        self._spin_bit = False

    def _close_begin(self, is_initiator: bool, now: float) -> None:
        """
        Begin the close procedure.
        """
        self._close_at = now + 3 * self._loss.get_probe_timeout()
        if is_initiator:
            self._set_state(QuicConnectionState.CLOSING)
        else:
            self._set_state(QuicConnectionState.DRAINING)

    def _close_end(self) -> None:
        """
        End the close procedure.
        """
        self._close_at = None
        for epoch in self._spaces.keys():
            self._discard_epoch(epoch)
        self._events.append(self._close_event)
        self._set_state(QuicConnectionState.TERMINATED)

        # signal log end
        if self._quic_logger is not None:
            self._configuration.quic_logger.end_trace(self._quic_logger)
            self._quic_logger = None

    def _confirm_handshake(self) -> None:
        """
        Called when the handshake is confirmed.

        https://datatracker.ietf.org/doc/html/rfc9001#section-4.1.2
        """
        self._discard_epoch(tls.Epoch.HANDSHAKE)
        self._handshake_confirmed = True
        self._loss.handshake_confirmed = True
        self._loss.peer_completed_address_validation = True

        # Start the key update requested before the handshake was confirmed.
        if self._key_update_pending:
            self._cryptos[tls.Epoch.ONE_RTT].update_key()
            self._key_update_pending = False

    def _connect(self, now: float) -> None:
        """
        Start the client handshake.
        """
        assert self._is_client

        if self._quic_logger is not None:
            self._quic_logger.log_event(
                name="quic:version_information",
                data=self._quic_logger.encode_version_information(
                    chosen_version=self._version,
                    client_versions=self._configuration.supported_versions,
                ),
            )
            self._quic_logger.log_event(
                name="quic:alpn_information",
                data={
                    "client_alpns": [
                        {"string_value": protocol}
                        for protocol in self._configuration.alpn_protocols or []
                    ]
                },
            )

        self._close_at = now + self._idle_timeout()
        self._initialize(self._peer_cid.cid)

        self.tls.handle_message(b"", self._crypto_buffers)
        self._push_crypto_data()

    def _discard_epoch(self, epoch: tls.Epoch) -> None:
        if not self._spaces[epoch].discarded:
            self._logger.debug("Discarding epoch %s", epoch)
            self._cryptos[epoch].teardown()
            if epoch == tls.Epoch.INITIAL:
                # Tear the crypto pairs, but do not log the event,
                # to avoid duplicate log entries.
                for crypto in self._cryptos_initial.values():
                    crypto.recv._teardown_cb = NoCallback
                    crypto.send._teardown_cb = NoCallback
                    crypto.teardown()
            self._loss.discard_space(self._spaces[epoch])
            self._spaces[epoch].discarded = True

    def _discard_oversized_datagrams(self) -> None:
        """
        Discard the queued DATAGRAM frames which can no longer be sent, as they
        would block the ones behind them.
        """
        capacity = self.get_datagram_frame_capacity()
        kept = deque(
            data
            for data in self._datagrams_pending
            if capacity is not None and len(data) <= capacity
        )
        if len(kept) < len(self._datagrams_pending):
            self._logger.info(
                "Dropping %d datagrams which exceed the capacity of a DATAGRAM frame",
                len(self._datagrams_pending) - len(kept),
            )
        self._datagrams_pending = kept

    def _fetch_session_ticket(self, label: bytes) -> tls.SessionTicket | None:
        ticket = self._session_ticket_fetcher(label)

        # Reject a ticket from another QUIC version outright, falling back to a full
        # handshake rather than only rejecting 0-RTT data (RFC 9369 section 5).
        if ticket is None or self._is_session_ticket_from_other_version(ticket):
            return None

        # A ticket which does not allow 0-RTT data needs no further checks.
        if ticket.max_early_data_size is None:
            return ticket

        # Reject 0-RTT data sent for another application protocol (RFC 9846 section
        # 4.3.10).
        if ticket.alpn_protocol != self.tls.alpn_negotiated:
            self._logger.info(
                "Rejecting 0-RTT data as the ticket is for another ALPN protocol"
            )
            return replace(ticket, max_early_data_size=None)

        # Reject 0-RTT data unless the limits and extensions the client remembers
        # from the ticket are still supported (RFC 9000 section 7.4.1, RFC 9221
        # section 3, draft-ietf-quic-reliable-stream-reset section 3).
        try:
            stored = get_transport_parameters(ticket.other_extensions)
        except (KeyError, ValueError):
            self._logger.info(
                "Rejecting 0-RTT data as the ticket has no valid transport parameters"
            )
            return replace(ticket, max_early_data_size=None)
        current = get_transport_parameters(self.tls.handshake_extensions)
        for attr in [
            "active_connection_id_limit",
            "initial_max_data",
            "initial_max_stream_data_bidi_local",
            "initial_max_stream_data_bidi_remote",
            "initial_max_stream_data_uni",
            "initial_max_streams_bidi",
            "initial_max_streams_uni",
            "max_datagram_frame_size",
            "reset_stream_at",
        ]:
            if (getattr(stored, attr) or 0) > (getattr(current, attr) or 0):
                self._logger.info(
                    "Rejecting 0-RTT data as %s is lower than in the ticket", attr
                )
                return replace(ticket, max_early_data_size=None)
        return ticket

    def _find_network_path(self, addr: NetworkAddress) -> QuicNetworkPath:
        # check existing network paths
        for idx, network_path in enumerate(self._network_paths):
            if network_path.addr == addr:
                return network_path

        # new network path
        network_path = QuicNetworkPath(addr)
        self._logger.debug("Network path %s discovered", network_path.addr)
        return network_path

    def _find_preferred_address(self) -> NetworkAddress | None:
        """
        Return the server's preferred address in the same address family and
        format as the current server address, or `None` if there is none.
        """
        assert self._remote_preferred_address is not None
        addr = self._network_paths[0].addr
        try:
            host = ipaddress.ip_address(addr[0])
        except (TypeError, ValueError):
            return None

        # Datagram sockets report IPv4 peers of a dual-stack IPv6 socket as
        # IPv4-mapped addresses, along with a flow info and scope ID.
        if host.version == 4:
            preferred = self._remote_preferred_address.ipv4_address
            host_prefix = ""
        elif host.ipv4_mapped is not None:
            host = host.ipv4_mapped
            preferred = self._remote_preferred_address.ipv4_address
            host_prefix = "::ffff:"
        else:
            preferred = self._remote_preferred_address.ipv6_address
            host_prefix = ""
        if preferred is None:
            return None

        # Refuse addresses which are malformed or could be used for request
        # forgery, see RFC 9000 section 21.5.6.
        preferred_host = ipaddress.ip_address(preferred[0])
        if (
            preferred[1] == 0
            or preferred_host.is_multicast
            or preferred_host == ipaddress.IPv4Address("255.255.255.255")
            or (preferred_host.is_loopback and not host.is_loopback)
            or (preferred_host.version == 6 and preferred_host.ipv4_mapped is not None)
        ):
            return None

        preferred_addr: NetworkAddress = (host_prefix + preferred[0], preferred[1])
        if len(addr) == 4:
            preferred_addr += (0, 0)
        if preferred_addr == addr:
            return None
        return preferred_addr

    def _flush_builder(
        self,
        builder: QuicPacketBuilder,
        network_path: QuicNetworkPath,
        peer_cid: bytes,
        now: float,
    ) -> list[tuple[bytes, NetworkAddress]]:
        """
        Register the packets built by `builder` and return the datagrams to send
        on `network_path`.
        """
        datagrams, packets = builder.flush()

        if datagrams:
            self._packet_number = builder.packet_number

            # register packets
            sent_handshake = False
            for packet in packets:
                packet.sent_time = now
                self._loss.on_packet_sent(
                    packet=packet, space=self._spaces[packet.epoch]
                )
                if packet.epoch == tls.Epoch.HANDSHAKE:
                    sent_handshake = True

                # Restart the idle timer on the first ack-eliciting packet sent
                # since the last one received (RFC 9000 section 10.1).
                if (
                    packet.is_ack_eliciting
                    and not self._ack_eliciting_sent_since_receipt
                ):
                    self._close_at = now + self._idle_timeout()
                    self._ack_eliciting_sent_since_receipt = True

                # log packet
                if self._quic_logger is not None:
                    self._quic_logger.log_event(
                        name="quic:packet_sent",
                        data={
                            "frames": packet.quic_logger_frames,
                            "header": {
                                "packet_number": packet.packet_number,
                                "packet_type": self._quic_logger.packet_type(
                                    packet.packet_type
                                ),
                                "scid": (
                                    ""
                                    if packet.packet_type == QuicPacketType.ONE_RTT
                                    else dump_cid(self.host_cid)
                                ),
                                "dcid": dump_cid(peer_cid),
                            },
                            "raw": {"length": packet.sent_bytes},
                        },
                    )

            # check if we can discard initial keys
            if sent_handshake and self._is_client:
                self._discard_epoch(tls.Epoch.INITIAL)

        # return datagrams to send and the destination network address
        ret = []
        for datagram in datagrams:
            payload_length = len(datagram)
            network_path.bytes_sent += payload_length
            ret.append((datagram, network_path.addr))

            if self._quic_logger is not None:
                self._quic_logger.log_event(
                    name="quic:udp_datagrams_sent",
                    data={"count": 1, "raw": [{"length": payload_length}]},
                )
        return ret

    def _get_or_create_stream(self, frame_type: int, stream_id: int) -> QuicStream:
        """
        Get or create a stream in response to a received frame.
        """
        if self._stream_is_discarded(stream_id):
            # the stream was created, but its state was since discarded
            raise StreamFinishedError

        stream = self._streams.get(stream_id, None)
        if stream is None:
            # check initiator
            if stream_is_client_initiated(stream_id) == self._is_client:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.STREAM_STATE_ERROR,
                    frame_type=frame_type,
                    reason_phrase="Wrong stream initiator",
                )

            # determine limits
            if stream_is_unidirectional(stream_id):
                max_stream_data_local = self._local_max_stream_data_uni
                max_stream_data_remote = 0
            else:
                max_stream_data_local = self._local_max_stream_data_bidi_remote
                max_stream_data_remote = self._remote_max_stream_data_bidi_local
            max_streams = self._stream_limit(stream_id)

            # check max streams
            stream_count = (stream_id // 4) + 1
            if stream_count > max_streams.value:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.STREAM_LIMIT_ERROR,
                    frame_type=frame_type,
                    reason_phrase="Too many streams open",
                )

            # Opening a stream also opens all lower-numbered streams of the same
            # type (RFC 9000 section 2.1).
            for new_stream_id in range(
                max_streams.used * 4 + stream_id % 4, stream_id + 4, 4
            ):
                self._logger.debug("Stream %d created by peer", new_stream_id)
                stream = self._streams[new_stream_id] = QuicStream(
                    stream_id=new_stream_id,
                    max_stream_data_local=max_stream_data_local,
                    max_stream_data_remote=max_stream_data_remote,
                    writable=not stream_is_unidirectional(stream_id),
                )
            max_streams.used = stream_count
        return stream

    def _get_or_create_stream_for_send(self, stream_id: int) -> QuicStream:
        """
        Get or create a QUIC stream in order to send data to the peer.

        This always occurs as a result of an API call.
        """
        if not self._stream_can_send(stream_id):
            raise StreamTypeError(
                "Cannot send data on peer-initiated unidirectional stream"
            )
        if self._stream_is_discarded(stream_id):
            raise StreamStateError("Cannot send data on a finished stream")

        stream = self._streams.get(stream_id, None)
        if stream is None:
            # check initiator
            if stream_is_client_initiated(stream_id) != self._is_client:
                raise StreamStateError(
                    "Cannot send data on unknown peer-initiated stream"
                )

            # determine limits
            if stream_is_unidirectional(stream_id):
                max_stream_data_local = 0
                max_stream_data_remote = self._remote_max_stream_data_uni
                max_streams = self._remote_max_streams_uni
                streams_blocked = self._streams_blocked_uni
            else:
                max_stream_data_local = self._local_max_stream_data_bidi_local
                max_stream_data_remote = self._remote_max_stream_data_bidi_remote
                max_streams = self._remote_max_streams_bidi
                streams_blocked = self._streams_blocked_bidi

            # create stream
            is_unidirectional = stream_is_unidirectional(stream_id)
            stream = self._streams[stream_id] = QuicStream(
                stream_id=stream_id,
                max_stream_data_local=max_stream_data_local,
                max_stream_data_remote=max_stream_data_remote,
                readable=not is_unidirectional,
            )
            if is_unidirectional:
                self._local_next_stream_id_uni = stream_id + 4
            else:
                self._local_next_stream_id_bidi = stream_id + 4

            # mark stream as blocked if needed
            if stream_id // 4 >= max_streams:
                stream.is_blocked = True
                streams_blocked.append(stream)
                self._streams_blocked_pending = True
        return stream

    def _handle_session_ticket(self, session_ticket: tls.SessionTicket) -> None:
        if (
            session_ticket.max_early_data_size is not None
            and session_ticket.max_early_data_size != MAX_EARLY_DATA
        ):
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=QuicFrameType.CRYPTO,
                reason_phrase=(
                    f"Invalid max_early_data value {session_ticket.max_early_data_size}"
                ),
            )
        self._session_ticket_handler(session_ticket)

    def _handle_tls_extensions(self, extensions: list[tls.Extension]) -> None:
        """
        Callback which is invoked by the TLS engine with the extensions it does
        not handle itself: those of each ClientHello for servers, before
        answering it, and those of EncryptedExtensions for clients.

        This is where the transport parameters are received.
        """
        # QUIC does not use TLS 1.3 middlebox compatibility mode (RFC 9001 section 8.4).
        if not self._is_client and self.tls.legacy_session_id:
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=self._crypto_frame_type,
                reason_phrase="ClientHello has a non-empty legacy_session_id",
            )

        # A ClientHello after a HelloRetryRequest must have the same transport
        # parameters (RFC 9846 section 4.2.2), which we have already applied.
        transport_parameters = dict(extensions).get(
            tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS
        )
        if self._remote_transport_parameters is not None:
            if transport_parameters != self._remote_transport_parameters:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=self._crypto_frame_type,
                    reason_phrase="ClientHello has different transport parameters",
                )
            return

        # Parse the remote transport parameters. A server applies the client's at
        # once. A client applies the server's once it installs 1-RTT keys, as its
        # 0-RTT packets must keep using the remembered ones (RFC 9000 section
        # 7.4.1).
        quic_transport_parameters = self._parse_transport_parameters(extensions)
        if self._is_client:
            self._pending_server_transport_parameters = quic_transport_parameters
        else:
            self._apply_transport_parameters(quic_transport_parameters)
        self._remote_transport_parameters = transport_parameters

        # For servers, determine the Negotiated Version.
        if not self._is_client and not self._version_negotiated_compatible:
            if self._remote_version_information is not None:
                # Pick the first version we support in the client's available versions,
                # which is compatible with the current version.
                for version in self._remote_version_information.available_versions:
                    if version == self._version:
                        # Stay with the current version.
                        break
                    elif (
                        version in self._configuration.supported_versions
                        and is_version_compatible(self._version, version)
                    ):
                        # Change version.
                        self._version = version
                        self._cryptos[tls.Epoch.INITIAL] = self._cryptos_initial[
                            version
                        ]

                        # Update our transport parameters to reflect the chosen version.
                        self.tls.handshake_extensions = [
                            (
                                tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS,
                                self._serialize_transport_parameters(),
                            )
                        ]
                        break
            self._version_negotiated_compatible = True
            self._logger.info(
                "Negotiated protocol version %s", pretty_protocol_version(self._version)
            )

    def _initialize(self, peer_cid: bytes) -> None:
        # TLS
        self.tls = tls.Context(
            alpn_protocols=self._configuration.alpn_protocols,
            cadata=self._configuration.cadata,
            cafile=self._configuration.cafile,
            capath=self._configuration.capath,
            cipher_suites=self.configuration.cipher_suites,
            is_client=self._is_client,
            logger=self._logger,
            max_early_data=None if self._is_client else MAX_EARLY_DATA,
            server_name=self._configuration.server_name,
            verify_mode=self._configuration.verify_mode,
        )
        self.tls.certificate = self._configuration.certificate
        self.tls.certificate_chain = self._configuration.certificate_chain
        self.tls.certificate_private_key = self._configuration.private_key
        self.tls.handshake_extensions = [
            (
                tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS,
                self._serialize_transport_parameters(),
            )
        ]

        # TLS session resumption
        session_ticket = self._configuration.session_ticket
        if (
            self._is_client
            and session_ticket is not None
            and session_ticket.is_valid
            and session_ticket.server_name == self._configuration.server_name
            and not self._is_session_ticket_from_other_version(session_ticket)
        ):
            self.tls.session_ticket = self._configuration.session_ticket

            # 0-RTT requires a max_early_data_size of 0xffffffff (RFC 9001 section
            # 4.6.1), an application protocol we still offer (RFC 9846 section 4.3.10)
            # and the server's transport parameters (RFC 9000 section 7.4.1).
            if session_ticket.max_early_data_size is not None:
                usable = (
                    session_ticket.max_early_data_size == MAX_EARLY_DATA
                    and session_ticket.alpn_protocol
                    in (self._configuration.alpn_protocols or [None])
                )
                if usable:
                    try:
                        quic_transport_parameters = self._parse_transport_parameters(
                            session_ticket.other_extensions, from_session_ticket=True
                        )
                        self._apply_transport_parameters(
                            quic_transport_parameters, from_session_ticket=True
                        )
                    except QuicConnectionError:
                        usable = False
                if not usable:
                    self._logger.info(
                        "Not sending 0-RTT data as the ticket's 0-RTT parameters "
                        "are invalid"
                    )
                    self.tls.session_ticket = replace(
                        session_ticket, max_early_data_size=None
                    )

        # TLS callbacks
        self.tls.alpn_cb = self._alpn_handler
        if self._session_ticket_fetcher is not None:
            self.tls.get_session_ticket_cb = self._fetch_session_ticket
        if self._session_ticket_handler is not None:
            self.tls.new_session_ticket_cb = self._handle_session_ticket
        self.tls.received_extensions_cb = self._handle_tls_extensions
        self.tls.update_traffic_key_cb = self._update_traffic_key

        # packet spaces
        def create_crypto_pair(epoch: tls.Epoch) -> CryptoPair:
            epoch_name = ["initial", "0rtt", "handshake", "1rtt"][epoch.value]
            secret_names = [
                f"server_{epoch_name}_secret",
                f"client_{epoch_name}_secret",
            ]
            recv_secret_name = secret_names[not self._is_client]
            send_secret_name = secret_names[self._is_client]
            return CryptoPair(
                recv_setup_cb=partial(self._log_key_updated, recv_secret_name),
                recv_teardown_cb=partial(self._log_key_retired, recv_secret_name),
                send_setup_cb=partial(self._log_key_updated, send_secret_name),
                send_teardown_cb=partial(self._log_key_retired, send_secret_name),
            )

        # To enable version negotiation, setup encryption keys for all
        # our supported versions.
        self._cryptos_initial = {}
        for version in self._configuration.supported_versions:
            pair = CryptoPair()
            pair.setup_initial(cid=peer_cid, is_client=self._is_client, version=version)
            self._cryptos_initial[version] = pair

        self._cryptos = dict(
            (epoch, create_crypto_pair(epoch))
            for epoch in (
                tls.Epoch.ZERO_RTT,
                tls.Epoch.HANDSHAKE,
                tls.Epoch.ONE_RTT,
            )
        )
        self._cryptos[tls.Epoch.INITIAL] = self._cryptos_initial[self._version]

        self._crypto_buffers = {
            tls.Epoch.INITIAL: BufferWriter(),
            tls.Epoch.HANDSHAKE: BufferWriter(),
            tls.Epoch.ONE_RTT: BufferWriter(),
        }
        self._crypto_streams = {
            tls.Epoch.INITIAL: QuicStream(),
            tls.Epoch.HANDSHAKE: QuicStream(),
            tls.Epoch.ONE_RTT: QuicStream(),
        }
        self._spaces = {
            tls.Epoch.INITIAL: QuicPacketSpace(),
            tls.Epoch.HANDSHAKE: QuicPacketSpace(),
            tls.Epoch.ONE_RTT: QuicPacketSpace(is_application_data=True),
        }
        self._loss.spaces = list(self._spaces.values())

    def _is_session_ticket_from_other_version(self, ticket: tls.SessionTicket) -> bool:
        """
        Return whether `ticket` was issued on a connection using another QUIC
        version, as such a ticket must not be used (RFC 9369 section 5), and log
        it if so.

        The ticket holds the server's transport parameters. A server which does not
        send version information does not support QUIC version 2 (RFC 9369 section
        4), so that connection used QUIC version 1. If the parameters cannot be
        read, the version is unknown and the ticket is not rejected.
        """
        try:
            parameters = get_transport_parameters(ticket.other_extensions)
        except (KeyError, ValueError):
            return False
        ticket_version: int = QuicProtocolVersion.VERSION_1
        if parameters.version_information is not None:
            ticket_version = parameters.version_information.chosen_version
        if ticket_version == self._version:
            return False
        self._logger.info(
            "Ignoring the session ticket as it was issued for protocol version %s",
            pretty_protocol_version(ticket_version),
        )
        return True

    def _handle_ack_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle an ACK frame.
        """
        try:
            ack_rangeset, ack_delay_encoded = pull_ack_frame(buf)
        except ValueError as exc:
            # A negative packet number is a frame encoding error (RFC 9000
            # section 19.3.1).
            raise QuicConnectionError(
                error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                frame_type=frame_type,
                reason_phrase=str(exc),
            )
        if frame_type == QuicFrameType.ACK_ECN:
            buf.pull_uint_var()
            buf.pull_uint_var()
            buf.pull_uint_var()
        ack_delay = (ack_delay_encoded << self._remote_ack_delay_exponent) / 1000000

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_ack_frame(ranges=ack_rangeset, delay=ack_delay)
            )

        # Reject acknowledgments for packets which were not sent (RFC 9000
        # section 13.1).
        space = self._spaces[context.epoch]
        if ack_rangeset.stop - 1 > space.largest_sent_packet:
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=frame_type,
                reason_phrase="ACK frame acknowledges a packet which was not sent",
            )

        # check whether peer completed address validation
        if not self._loss.peer_completed_address_validation and context.epoch in (
            tls.Epoch.HANDSHAKE,
            tls.Epoch.ONE_RTT,
        ):
            self._loss.peer_completed_address_validation = True

        self._loss.on_ack_received(
            ack_rangeset=ack_rangeset,
            ack_delay=ack_delay,
            now=context.time,
            space=space,
        )

    def _handle_connection_close_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a CONNECTION_CLOSE frame.
        """
        error_code = buf.pull_uint_var()
        if frame_type == QuicFrameType.TRANSPORT_CLOSE:
            frame_type = buf.pull_uint_var()
        else:
            frame_type = None
        reason_length = buf.pull_uint_var()
        try:
            reason_phrase = buf.pull_bytes(reason_length).decode("utf8")
        except UnicodeDecodeError:
            reason_phrase = ""

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_connection_close_frame(
                    error_code=error_code,
                    frame_type=frame_type,
                    reason_phrase=reason_phrase,
                )
            )

        self._logger.info(
            "Connection close received (code 0x%X, reason %s)",
            error_code,
            reason_phrase,
        )
        if self._close_event is None:
            self._close_event = events.ConnectionTerminated(
                error_code=error_code,
                frame_type=frame_type,
                reason_phrase=reason_phrase,
            )
            self._close_begin(is_initiator=False, now=context.time)

    def _handle_crypto_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a CRYPTO frame.
        """
        offset = buf.pull_uint_var()
        length = buf.pull_uint_var()
        if offset + length > UINT_VAR_MAX:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                frame_type=frame_type,
                reason_phrase="offset + length cannot exceed 2^62 - 1",
            )
        frame = QuicStreamFrame(offset=offset, data=buf.pull_bytes(length))

        # Log the frame.
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_crypto_frame(frame)
            )

        stream = self._crypto_streams[context.epoch]
        pending = offset + length - stream.receiver.starting_offset()

        # Encryption levels other than the one TLS reads from can only carry
        # data which was already received (RFC 9001 section 4.1.3).
        if pending > 0 and context.epoch != self._crypto_receive_epoch:
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=frame_type,
                reason_phrase="New CRYPTO data at an unexpected encryption level",
            )

        if pending > MAX_PENDING_CRYPTO:
            raise QuicConnectionError(
                error_code=QuicErrorCode.CRYPTO_BUFFER_EXCEEDED,
                frame_type=frame_type,
                reason_phrase="too much crypto buffering",
            )
        try:
            event = stream.receiver.handle_frame(frame)
        except TooManyRangesError as exc:
            raise QuicConnectionError(
                error_code=QuicErrorCode.CRYPTO_BUFFER_EXCEEDED,
                frame_type=frame_type,
                reason_phrase=str(exc),
            )
        if event is not None:
            # Pass data to TLS layer, which may cause calls to:
            # - _alpn_handler
            # - _handle_tls_extensions
            # - _update_traffic_key
            self._crypto_frame_type = frame_type
            self._crypto_packet_time = context.time
            self._crypto_packet_version = context.version
            try:
                self.tls.handle_message(event.data, self._crypto_buffers)
                self._push_crypto_data()
            except tls.Alert as exc:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.CRYPTO_ERROR + int(exc.description),
                    frame_type=frame_type,
                    reason_phrase=str(exc),
                )

            # A HelloRetryRequest rejects 0-RTT (RFC 9001 section 4.6.2), so stop
            # sending 0-RTT packets.
            if (
                self._is_client
                and self.tls.hello_retry_requested
                and self._cryptos[tls.Epoch.ZERO_RTT].send.is_valid()
            ):
                self._cryptos[tls.Epoch.ZERO_RTT].send.teardown()

            # Update the current epoch.
            if not self._handshake_complete and self.tls.state in [
                tls.State.CLIENT_POST_HANDSHAKE,
                tls.State.SERVER_POST_HANDSHAKE,
            ]:
                self._handshake_complete = True

                # for servers, the handshake is now confirmed
                if not self._is_client:
                    self._confirm_handshake()
                    self._handshake_done_pending = True

                self._replenish_connection_ids()
                self._events.append(
                    events.HandshakeCompleted(
                        alpn_protocol=self.tls.alpn_negotiated,
                        cipher_suite=self.tls.key_schedule.cipher_suite,
                        early_data_accepted=self.tls.early_data_accepted,
                        peer_certificates=self.tls.peer_certificates,
                        session_resumed=self.tls.session_resumed,
                    )
                )
                self._logger.info(
                    "ALPN negotiated protocol %s", self.tls.alpn_negotiated
                )
        else:
            self._logger.info(
                "Duplicate CRYPTO data received for epoch %s", context.epoch
            )

            # If a server receives duplicate CRYPTO in an INITIAL packet,
            # it can assume the client did not receive the server's CRYPTO.
            if (
                not self._is_client
                and context.epoch == tls.Epoch.INITIAL
                and not self._crypto_retransmitted
            ):
                self._loss.reschedule_data(now=context.time, speed_up_handshake=True)
                self._crypto_retransmitted = True

    def _handle_data_blocked_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a DATA_BLOCKED frame.
        """
        limit = buf.pull_uint_var()

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_data_blocked_frame(limit=limit)
            )

    def _handle_datagram_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a DATAGRAM frame.
        """
        start = buf.tell()
        if frame_type == QuicFrameType.DATAGRAM_WITH_LENGTH:
            length = buf.pull_uint_var()
        else:
            length = buf.capacity - start
        data = buf.pull_bytes(length)

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_datagram_frame(length=length)
            )

        # check frame is allowed
        if (
            self._configuration.max_datagram_frame_size is None
            or buf.tell() - start >= self._configuration.max_datagram_frame_size
        ):
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=frame_type,
                reason_phrase="Unexpected DATAGRAM frame",
            )

        self._events.append(events.DatagramFrameReceived(data=data))

    def _handle_handshake_done_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a HANDSHAKE_DONE frame.
        """
        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_handshake_done_frame()
            )

        if not self._is_client:
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=frame_type,
                reason_phrase="Clients must not send HANDSHAKE_DONE frames",
            )

        # for clients, the handshake is now confirmed
        if not self._handshake_confirmed:
            self._confirm_handshake()

    def _handle_max_data_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a MAX_DATA frame.

        This adjusts the total amount of we can send to the peer.
        """
        max_data = buf.pull_uint_var()

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_connection_limit_frame(
                    frame_type=frame_type, maximum=max_data
                )
            )

        if max_data > self._remote_max_data:
            self._logger.debug("Remote max_data raised to %d", max_data)
            self._remote_max_data = max_data

    def _handle_max_stream_data_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a MAX_STREAM_DATA frame.

        This adjusts the amount of data we can send on a specific stream.
        """
        stream_id = buf.pull_uint_var()
        max_stream_data = buf.pull_uint_var()

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_max_stream_data_frame(
                    maximum=max_stream_data, stream_id=stream_id
                )
            )

        # check stream direction
        self._assert_stream_can_send(frame_type, stream_id)

        stream = self._get_or_create_stream(frame_type, stream_id)
        if max_stream_data > stream.max_stream_data_remote:
            self._logger.debug(
                "Stream %d remote max_stream_data raised to %d",
                stream_id,
                max_stream_data,
            )
            stream.max_stream_data_remote = max_stream_data

    def _handle_max_streams_bidi_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a MAX_STREAMS_BIDI frame.

        This raises number of bidirectional streams we can initiate to the peer.
        """
        max_streams = buf.pull_uint_var()
        if max_streams > STREAM_COUNT_MAX:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                frame_type=frame_type,
                reason_phrase="Maximum Streams cannot exceed 2^60",
            )

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_connection_limit_frame(
                    frame_type=frame_type, maximum=max_streams
                )
            )

        if max_streams > self._remote_max_streams_bidi:
            self._logger.debug("Remote max_streams_bidi raised to %d", max_streams)
            self._remote_max_streams_bidi = max_streams
            self._unblock_streams(is_unidirectional=False)

    def _handle_max_streams_uni_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a MAX_STREAMS_UNI frame.

        This raises number of unidirectional streams we can initiate to the peer.
        """
        max_streams = buf.pull_uint_var()
        if max_streams > STREAM_COUNT_MAX:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                frame_type=frame_type,
                reason_phrase="Maximum Streams cannot exceed 2^60",
            )

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_connection_limit_frame(
                    frame_type=frame_type, maximum=max_streams
                )
            )

        if max_streams > self._remote_max_streams_uni:
            self._logger.debug("Remote max_streams_uni raised to %d", max_streams)
            self._remote_max_streams_uni = max_streams
            self._unblock_streams(is_unidirectional=True)

    def _handle_new_connection_id_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a NEW_CONNECTION_ID frame.
        """
        sequence_number = buf.pull_uint_var()
        retire_prior_to = buf.pull_uint_var()
        length = buf.pull_uint8()
        connection_id = buf.pull_bytes(length)
        stateless_reset_token = buf.pull_bytes(STATELESS_RESET_TOKEN_SIZE)
        if not connection_id or len(connection_id) > CONNECTION_ID_MAX_SIZE:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                frame_type=frame_type,
                reason_phrase="Length must be greater than 0 and less than 20",
            )

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_new_connection_id_frame(
                    connection_id=connection_id,
                    retire_prior_to=retire_prior_to,
                    sequence_number=sequence_number,
                    stateless_reset_token=stateless_reset_token,
                )
            )

        # sanity check
        if retire_prior_to > sequence_number:
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=frame_type,
                reason_phrase="Retire Prior To is greater than Sequence Number",
            )

        # only accept retire_prior_to if it is bigger than the one we know
        self._peer_retire_prior_to = max(retire_prior_to, self._peer_retire_prior_to)

        # determine which CIDs to retire
        change_cid = False
        retire = [
            cid
            for cid in self._peer_cid_available
            if cid.sequence_number < self._peer_retire_prior_to
        ]
        if self._peer_cid.sequence_number < self._peer_retire_prior_to:
            change_cid = True
            retire.insert(0, self._peer_cid)
        for network_path in self._network_paths:
            if (
                network_path.peer_cid is not None
                and network_path.peer_cid.sequence_number < self._peer_retire_prior_to
            ):
                retire.append(network_path.peer_cid)
                network_path.peer_cid = None

        # update available CIDs
        self._peer_cid_available = [
            cid
            for cid in self._peer_cid_available
            if cid.sequence_number >= self._peer_retire_prior_to
        ]
        self._peer_cid_sequence_numbers = set(
            seq
            for seq in self._peer_cid_sequence_numbers
            if seq >= self._peer_retire_prior_to
        )
        if (
            sequence_number >= self._peer_retire_prior_to
            and sequence_number not in self._peer_cid_sequence_numbers
        ):
            self._peer_cid_available.append(
                QuicConnectionId(
                    cid=connection_id,
                    sequence_number=sequence_number,
                    stateless_reset_token=stateless_reset_token,
                )
            )
            self._peer_cid_sequence_numbers.add(sequence_number)

        # retire previous CIDs
        for quic_connection_id in retire:
            self._retire_peer_cid(quic_connection_id)

        # assign new CID if we retired the active one
        if change_cid:
            self._consume_peer_cid()

        # Check the number of active connection IDs, including the selected one and
        # those reserved for paths being validated.
        reserved_count = sum(
            1
            for network_path in self._network_paths
            if network_path.peer_cid is not None
        )
        if (
            1 + len(self._peer_cid_available) + reserved_count
            > self._local_active_connection_id_limit
        ):
            raise QuicConnectionError(
                error_code=QuicErrorCode.CONNECTION_ID_LIMIT_ERROR,
                frame_type=frame_type,
                reason_phrase="Too many active connection IDs",
            )

        # Check the number of retired connection IDs pending, though with a safer limit
        # than the 2x recommended in section 5.1.2 of the RFC.  Note that we are doing
        # the check here and not in _retire_peer_cid() because we know the frame type to
        # use here, and because it is the new connection id path that is potentially
        # dangerous.  We may transiently go a bit over the limit due to unacked frames
        # getting added back to the list, but that's ok as it is bounded.
        if len(self._retire_connection_ids) > min(
            self._local_active_connection_id_limit * 4, MAX_PENDING_RETIRES
        ):
            raise QuicConnectionError(
                error_code=QuicErrorCode.CONNECTION_ID_LIMIT_ERROR,
                frame_type=frame_type,
                reason_phrase="Too many pending retired connection IDs",
            )

    def _handle_new_token_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a NEW_TOKEN frame.
        """
        length = buf.pull_uint_var()
        token = buf.pull_bytes(length)

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_new_token_frame(token=token)
            )

        if not self._is_client:
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=frame_type,
                reason_phrase="Clients must not send NEW_TOKEN frames",
            )

        if self._token_handler is not None:
            self._token_handler(token)

    def _handle_padding_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a PADDING frame.
        """
        # consume padding
        start = buf.tell()
        pos = start
        for byte in buf.data_slice(pos, buf.capacity):
            if byte:
                break
            pos += 1
        buf.seek(pos)

        # log frame, counting the frame type byte which was already consumed
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_padding_frame(length=pos - start + 1)
            )

    def _handle_path_challenge_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a PATH_CHALLENGE frame.
        """
        data = buf.pull_bytes(8)

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_path_challenge_frame(data=data)
            )

        # Append the new path challenge unless our limit was reached.
        # This is technically not compliant with RFC 9000 but it's needed
        # to avoid resource exhaustion attacks.
        if len(context.network_path.remote_challenges) < MAX_REMOTE_CHALLENGES:
            context.network_path.remote_challenges.append(data)

    def _handle_path_response_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a PATH_RESPONSE frame.
        """
        data = buf.pull_bytes(8)

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_path_response_frame(data=data)
            )

        # A response validates the path its challenge was sent on (RFC 9000 section
        # 8.2.3). An unknown one is ignored, as its challenge may have been dropped
        # (RFC 9000 section 19.18).
        network_path = next(
            (path for path in self._network_paths if data in path.local_challenges),
            None,
        )
        if network_path is None:
            return
        self._logger.debug("Network path %s validated by challenge", network_path.addr)
        network_path.is_validated = True
        network_path.local_challenges.clear()

        # A client switches to the server's preferred address once it is validated,
        # using the connection ID reserved for it.
        if self._is_client and network_path.peer_cid is not None:
            self._logger.debug("Migrating to server address %s", network_path.addr)
            self._use_reserved_peer_cid(network_path)
            self._promote_network_path(network_path)

    def _handle_ping_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a PING frame.
        """
        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(self._quic_logger.encode_ping_frame())

    def _handle_reset_stream_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a RESET_STREAM or RESET_STREAM_AT frame.
        """
        stream_id = buf.pull_uint_var()
        error_code = buf.pull_uint_var()
        final_size = buf.pull_uint_var()
        if frame_type == QuicFrameType.RESET_STREAM_AT:
            reliable_size = buf.pull_uint_var()
            if not self._configuration.reliable_stream_reset:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=frame_type,
                    reason_phrase="Unexpected RESET_STREAM_AT frame",
                )
            if reliable_size > final_size:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                    frame_type=frame_type,
                    reason_phrase="Reliable Size is greater than Final Size",
                )
        else:
            reliable_size = None

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_reset_stream_frame(
                    error_code=error_code,
                    final_size=final_size,
                    reliable_size=reliable_size,
                    stream_id=stream_id,
                )
            )

        # check stream direction
        self._assert_stream_can_receive(frame_type, stream_id)

        # check flow-control limits
        stream = self._get_or_create_stream(frame_type, stream_id)
        if final_size > stream.max_stream_data_local:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FLOW_CONTROL_ERROR,
                frame_type=frame_type,
                reason_phrase="Over stream data limit",
            )
        newly_received = max(0, final_size - stream.receiver.highest_offset)
        if self._local_max_data.used + newly_received > self._local_max_data.value:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FLOW_CONTROL_ERROR,
                frame_type=frame_type,
                reason_phrase="Over connection data limit",
            )

        # process reset
        self._logger.info(
            "Stream %d reset by peer (error code %d, final size %d)",
            stream_id,
            error_code,
            final_size,
        )
        try:
            event = stream.receiver.handle_reset(
                error_code=error_code,
                final_size=final_size,
                reliable_size=reliable_size,
            )
        except FinalSizeError as exc:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FINAL_SIZE_ERROR,
                frame_type=frame_type,
                reason_phrase=str(exc),
            )
        except ErrorCodeChangedError as exc:
            raise QuicConnectionError(
                error_code=QuicErrorCode.STREAM_STATE_ERROR,
                frame_type=frame_type,
                reason_phrase=str(exc),
            )
        if event is not None:
            self._report_stream_reset(event, stream)
        self._local_max_data.used += newly_received
        self._queue_stream(stream)

    def _handle_retire_connection_id_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a RETIRE_CONNECTION_ID frame.
        """
        sequence_number = buf.pull_uint_var()

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_retire_connection_id_frame(sequence_number)
            )

        if sequence_number >= self._host_cid_seq:
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=frame_type,
                reason_phrase="Cannot retire unknown connection ID",
            )

        # find the connection ID by sequence number
        for index, connection_id in enumerate(self._host_cids):
            if connection_id.sequence_number == sequence_number:
                if connection_id.cid == context.host_cid:
                    raise QuicConnectionError(
                        error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                        frame_type=frame_type,
                        reason_phrase="Cannot retire current connection ID",
                    )
                self._logger.debug(
                    "Peer retiring CID %s (%d)",
                    dump_cid(connection_id.cid),
                    connection_id.sequence_number,
                )
                del self._host_cids[index]
                self._events.append(
                    events.ConnectionIdRetired(connection_id=connection_id.cid)
                )
                break

        # issue a new connection ID
        self._replenish_connection_ids()

    def _handle_stop_sending_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a STOP_SENDING frame.
        """
        stream_id = buf.pull_uint_var()
        error_code = buf.pull_uint_var()  # application error code

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_stop_sending_frame(
                    error_code=error_code, stream_id=stream_id
                )
            )

        # check stream direction
        self._assert_stream_can_send(frame_type, stream_id)

        # Reset the stream, copying the error code as recommended.
        #
        # https://datatracker.ietf.org/doc/html/rfc9000#section-3.5
        stream = self._get_or_create_stream(frame_type, stream_id)
        was_ended = stream.sender.is_ended
        stream.sender.reset(error_code=error_code)
        self._queue_stream(stream)

        # Only report a stop which ends the sending part: once the application
        # ended it, with a FIN or a reset, it has nothing left to send.
        if not was_ended:
            self._events.append(
                events.StopSendingReceived(error_code=error_code, stream_id=stream_id)
            )

    def _handle_stream_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a STREAM frame.
        """
        stream_id = buf.pull_uint_var()
        if frame_type & 4:
            offset = buf.pull_uint_var()
        else:
            offset = 0
        if frame_type & 2:
            length = buf.pull_uint_var()
        else:
            length = buf.capacity - buf.tell()
        if offset + length > UINT_VAR_MAX:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                frame_type=frame_type,
                reason_phrase="offset + length cannot exceed 2^62 - 1",
            )
        frame = QuicStreamFrame(
            offset=offset, data=buf.pull_bytes(length), fin=bool(frame_type & 1)
        )

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_stream_frame(frame=frame, stream_id=stream_id)
            )

        # check stream direction
        self._assert_stream_can_receive(frame_type, stream_id)

        # check flow-control limits
        stream = self._get_or_create_stream(frame_type, stream_id)
        if offset + length > stream.max_stream_data_local:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FLOW_CONTROL_ERROR,
                frame_type=frame_type,
                reason_phrase="Over stream data limit",
            )
        newly_received = max(0, offset + length - stream.receiver.highest_offset)
        if self._local_max_data.used + newly_received > self._local_max_data.value:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FLOW_CONTROL_ERROR,
                frame_type=frame_type,
                reason_phrase="Over connection data limit",
            )

        # process data
        try:
            event = stream.receiver.handle_frame(frame)
        except FinalSizeError as exc:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FINAL_SIZE_ERROR,
                frame_type=frame_type,
                reason_phrase=str(exc),
            )
        except TooManyRangesError as exc:
            raise QuicConnectionError(
                error_code=QuicErrorCode.INTERNAL_ERROR,
                frame_type=frame_type,
                reason_phrase=str(exc),
            )
        if event is not None:
            self._events.append(event)
            if not self._manual_flow_control:
                self._local_max_data_consumed += len(event.data)

        pending_reset_event = stream.receiver.get_pending_reset_event()
        if pending_reset_event is not None:
            self._report_stream_reset(pending_reset_event, stream)

        self._local_max_data.used += newly_received
        self._queue_stream(stream)

    def _handle_stream_data_blocked_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a STREAM_DATA_BLOCKED frame.
        """
        stream_id = buf.pull_uint_var()
        limit = buf.pull_uint_var()

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_stream_data_blocked_frame(
                    limit=limit, stream_id=stream_id
                )
            )

        # check stream direction
        self._assert_stream_can_receive(frame_type, stream_id)

        self._get_or_create_stream(frame_type, stream_id)

    def _handle_streams_blocked_frame(
        self, context: QuicReceiveContext, frame_type: int, buf: Buffer
    ) -> None:
        """
        Handle a STREAMS_BLOCKED frame.
        """
        limit = buf.pull_uint_var()
        if limit > STREAM_COUNT_MAX:
            raise QuicConnectionError(
                error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                frame_type=frame_type,
                reason_phrase="Maximum Streams cannot exceed 2^60",
            )

        # log frame
        if self._quic_logger is not None:
            context.quic_logger_frames.append(
                self._quic_logger.encode_streams_blocked_frame(
                    is_unidirectional=frame_type == QuicFrameType.STREAMS_BLOCKED_UNI,
                    limit=limit,
                )
            )

    def _handshake_data_stranded(self) -> bool:
        """
        Return whether HANDSHAKE data is waiting to be sent with no loss
        detection timer armed.

        Before the handshake is confirmed, 1-RTT packets do not arm the PTO
        (RFC 9002 section 6.2.1) and the peer may be unable to acknowledge them
        (RFC 9001 section 5.7), so they can fill the congestion window for good.

        This also holds when a server first sends its HANDSHAKE data, but the
        congestion window then has room for it.
        """
        return (
            not self._handshake_confirmed
            and self._cryptos[tls.Epoch.HANDSHAKE].send.is_valid()
            and not self._crypto_streams[tls.Epoch.HANDSHAKE].sender.buffer_is_empty
            and self._loss.get_loss_detection_time(amplification_limited=False) is None
        )

    def _is_stateless_reset(self, data: bytes, network_path: QuicNetworkPath) -> bool:
        """
        Check whether a datagram ends with the stateless reset token of the peer
        connection ID in use on a network path.

        https://datatracker.ietf.org/doc/html/rfc9000#section-10.3.1
        """
        # The active path uses the current connection ID, the others may have one
        # reserved for them. Servers have no path until the first INITIAL packet.
        if self._network_paths and network_path is self._network_paths[0]:
            connection_id: QuicConnectionId | None = self._peer_cid
        else:
            connection_id = network_path.peer_cid

        # Without a token, an empty datagram would match.
        if connection_id is None or not connection_id.stateless_reset_token:
            return False

        # The comparison must not leak the token through its timing.
        return hmac.compare_digest(
            data[-STATELESS_RESET_TOKEN_SIZE:], connection_id.stateless_reset_token
        )

    def _log_key_retired(self, key_type: str, trigger: str) -> None:
        """
        Log a key retirement.
        """
        if self._quic_logger is not None:
            self._quic_logger.log_event(
                name="quic:key_discarded",
                data={"key_type": key_type, "trigger": trigger},
            )

    def _log_key_updated(self, key_type: str, trigger: str) -> None:
        """
        Log a key update.
        """
        if self._quic_logger is not None:
            self._quic_logger.log_event(
                name="quic:key_updated",
                data={"key_type": key_type, "trigger": trigger},
            )

    def _next_mtu_probe_size(
        self, *, network_path: QuicNetworkPath, now: float
    ) -> int | None:
        """
        Return the size of the MTU probe which is due on the active path, or `None`
        if there is none.

        Probes need no timer of their own: loss detection covers them, and any
        datagram which is acknowledged or lost leads to another call.
        """
        if (
            self._close_pending
            or not self._handshake_confirmed
            or not self._path_mtu_discovery_enabled
            or not network_path.is_validated
            # Wait for the loss probe when there is one.
            or self._probe_pending
        ):
            return None

        if self._loss.path_mtu_discovery is None:
            self._loss.path_mtu_discovery = QuicPathMtuDiscovery(
                max_size=min(
                    # By default, fill a 1500 byte IPv6 packet.
                    self._configuration.max_datagram_size or 1452,
                    self._remote_max_udp_payload_size,
                ),
                now=now,
                size_handler=self._set_max_datagram_size,
            )
        return self._loss.path_mtu_discovery.next_probe_size(now=now)

    def _on_ack_delivery(
        self, delivery: QuicDeliveryState, space: QuicPacketSpace, highest_acked: int
    ) -> None:
        """
        Callback when an ACK frame is acknowledged or lost.
        """
        if delivery == QuicDeliveryState.ACKED:
            space.ack_queue.subtract(0, highest_acked + 1)

    def _on_connection_limit_delivery(
        self, delivery: QuicDeliveryState, limit: Limit
    ) -> None:
        """
        Callback when a MAX_DATA or MAX_STREAMS frame is acknowledged or lost.
        """
        if delivery != QuicDeliveryState.ACKED:
            limit.sent = 0

    def _on_handshake_done_delivery(self, delivery: QuicDeliveryState) -> None:
        """
        Callback when a HANDSHAKE_DONE frame is acknowledged or lost.
        """
        if delivery != QuicDeliveryState.ACKED:
            self._handshake_done_pending = True

    def _on_max_stream_data_delivery(
        self, delivery: QuicDeliveryState, stream: QuicStream
    ) -> None:
        """
        Callback when a MAX_STREAM_DATA frame is acknowledged or lost.
        """
        if delivery != QuicDeliveryState.ACKED:
            stream.max_stream_data_local_sent = 0
            self._queue_stream(stream)

    def _on_new_connection_id_delivery(
        self, delivery: QuicDeliveryState, connection_id: QuicConnectionId
    ) -> None:
        """
        Callback when a NEW_CONNECTION_ID frame is acknowledged or lost.
        """
        if delivery != QuicDeliveryState.ACKED:
            connection_id.was_sent = False

    def _on_path_challenge_delivery(
        self, delivery: QuicDeliveryState, network_path: QuicNetworkPath
    ) -> None:
        """
        Callback when a PATH_CHALLENGE frame is acknowledged or lost.
        """
        # A lost challenge is sent again with new data while the active path is
        # being validated, see RFC 9000 section 8.2.1.
        if (
            delivery != QuicDeliveryState.ACKED
            and network_path is self._network_paths[0]
            and not network_path.is_validated
        ):
            network_path.local_challenge_sent = False

    def _on_ping_delivery(
        self, delivery: QuicDeliveryState, uids: Sequence[int]
    ) -> None:
        """
        Callback when a PING frame is acknowledged or lost.
        """
        if delivery == QuicDeliveryState.ACKED:
            self._logger.debug("Received PING%s response", "" if uids else " (probe)")
            for uid in uids:
                self._events.append(events.PingAcknowledged(uid=uid))
        else:
            self._ping_pending.extend(uids)

    def _on_retire_connection_id_delivery(
        self, delivery: QuicDeliveryState, sequence_number: int
    ) -> None:
        """
        Callback when a RETIRE_CONNECTION_ID frame is acknowledged or lost.
        """
        if delivery != QuicDeliveryState.ACKED:
            self._retire_connection_ids.append(sequence_number)

    def _on_stop_sending_delivery(
        self, delivery: QuicDeliveryState, stream: QuicStream
    ) -> None:
        """
        Callback when a STOP_SENDING frame is acknowledged or lost.
        """
        stream.receiver.on_stop_sending_delivery(delivery)
        if stream.is_pending:
            self._queue_stream(stream)

    def _on_stream_data_delivery(
        self,
        delivery: QuicDeliveryState,
        stream: QuicStream,
        start: int,
        stop: int,
        fin: bool,
    ) -> None:
        """
        Callback when a STREAM frame is acknowledged or lost.
        """
        stream.sender.on_data_delivery(delivery, start, stop, fin)
        if stream.is_pending:
            self._queue_stream(stream)

    def _on_stream_reset_delivery(
        self, delivery: QuicDeliveryState, stream: QuicStream, reliable_size: int
    ) -> None:
        """
        Callback when a RESET_STREAM or RESET_STREAM_AT frame is acknowledged or lost.
        """
        stream.sender.on_reset_delivery(delivery, reliable_size)
        if stream.is_pending:
            self._queue_stream(stream)

    def _path_validation_deadline(self) -> float | None:
        """
        Return the time at which the validation of the active network path is
        abandoned, or `None` if it is not being validated.
        """
        if self._state in END_STATES or not self._network_paths:
            return None
        network_path = self._network_paths[0]
        if network_path.is_validated:
            return None
        return network_path.validation_deadline

    def _payload_received(
        self, context: QuicReceiveContext, plain: bytes
    ) -> tuple[bool, bool]:
        """
        Handle a QUIC packet payload.
        """
        buf = Buffer(data=plain)

        frame_found = False
        is_ack_eliciting = False
        is_probing = None
        while not buf.eof():
            # get frame type
            try:
                frame_type = buf.pull_uint_var()
            except BufferReadError:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                    frame_type=None,
                    reason_phrase="Malformed frame type",
                )

            # check frame type is known
            try:
                frame_handler, frame_epochs = self.__frame_handlers[frame_type]
            except KeyError:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                    frame_type=frame_type,
                    reason_phrase="Unknown frame type",
                )

            # check frame type is allowed for the epoch
            if context.epoch not in frame_epochs:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=frame_type,
                    reason_phrase="Unexpected frame type",
                )

            # handle the frame
            try:
                frame_handler(context, frame_type, buf)
            except BufferReadError:
                raise QuicConnectionError(
                    error_code=QuicErrorCode.FRAME_ENCODING_ERROR,
                    frame_type=frame_type,
                    reason_phrase="Failed to parse frame",
                )
            except StreamFinishedError:
                # we lack the state for the stream, ignore the frame
                pass

            # update ACK only / probing flags
            frame_found = True

            if frame_type not in NON_ACK_ELICITING_FRAME_TYPES:
                is_ack_eliciting = True

            if frame_type not in PROBING_FRAME_TYPES:
                is_probing = False
            elif is_probing is None:
                is_probing = True

        if not frame_found:
            raise QuicConnectionError(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=QuicFrameType.PADDING,
                reason_phrase="Packet contains no frames",
            )

        return is_ack_eliciting, bool(is_probing)

    def _probe_preferred_address(self) -> None:
        """
        Start validating the server's preferred address.

        https://datatracker.ietf.org/doc/html/rfc9000#section-9.6.1
        """
        addr = self._find_preferred_address()
        self._remote_preferred_address = None
        if addr is None or not self._peer_cid_available:
            return

        # Reserve a connection ID for this path, as a connection ID must not be
        # used to send to more than one destination address.
        network_path = QuicNetworkPath(addr)
        network_path.peer_cid = self._peer_cid_available.pop(0)
        self._add_network_path(network_path)
        self._logger.debug("Probing server preferred address %s", addr)

    def _queue_stream(self, stream: QuicStream) -> None:
        """
        Queue a stream which may have something to send, unless it already is.

        It joins at the back, so streams already waiting are served first.
        """
        # A frame can be lost after its stream was discarded.
        if stream.stream_id in self._streams:
            self._streams_queue.setdefault(stream.stream_id, stream)

    def _receive_retry_packet(
        self, header: QuicHeader, packet_without_tag: bytes, now: float
    ) -> None:
        """
        Handle a retry packet.

        A client acts upon at most one Retry packet, and only before it has processed
        a packet from the server. The packet is discarded if its Source Connection ID
        is the same as the Destination Connection ID of our Initial packet, if its
        Retry Token is empty, or if its integrity tag cannot be verified.

        The packet is also discarded if its version is not the one of our Initial
        packet (RFC 9369 section 4.1).

        See:
        https://datatracker.ietf.org/doc/html/rfc9000#section-17.2.5
        """
        if (
            self._is_client
            and self._state == QuicConnectionState.FIRSTFLIGHT
            and not self._retry_count
            and header.version == self._version
            and header.source_cid != self._peer_cid.cid
            and header.token
            and header.integrity_tag
            == get_retry_integrity_tag(
                packet_without_tag,
                self._peer_cid.cid,
                version=header.version,
            )
        ):
            if self._quic_logger is not None:
                self._quic_logger.log_event(
                    name="quic:packet_received",
                    data={
                        "frames": [],
                        "header": {
                            "packet_type": "retry",
                            "scid": dump_cid(header.source_cid),
                            "dcid": dump_cid(header.destination_cid),
                        },
                        "raw": {"length": header.packet_length},
                    },
                )

            self._peer_cid.cid = header.source_cid
            self._peer_token = header.token
            self._retry_count += 1
            self._retry_source_connection_id = header.source_cid
            self._logger.info("Retrying with token (%d bytes)", len(header.token))

            # Resend the same ClientHello, with Initial keys derived from the new
            # Destination Connection ID (RFC 9000 section 17.2.5.3).
            for version, crypto in self._cryptos_initial.items():
                crypto.setup_initial(
                    cid=header.source_cid, is_client=True, version=version
                )
            self._loss.on_first_flight_rejected(now=now)
        else:
            # Unexpected or invalid retry packet.
            if self._quic_logger is not None:
                self._quic_logger.log_event(
                    name="quic:packet_dropped",
                    data={
                        "details": {"reason": "unexpected_packet"},
                        "trigger": "rejected",
                        "raw": {"length": header.packet_length},
                    },
                )

    def _receive_stateless_reset(self, payload_length: int, now: float) -> None:
        """
        Handle a Stateless Reset, which the peer sends when it has lost the state
        of the connection.
        """
        if self._quic_logger is not None:
            self._quic_logger.log_event(
                name="quic:packet_received",
                data={
                    "frames": [],
                    "header": {"packet_type": "stateless_reset"},
                    "raw": {"length": payload_length},
                },
            )

        self._logger.info("Stateless reset received")
        if self._close_event is None:
            self._close_event = events.ConnectionTerminated(
                error_code=QuicErrorCode.INTERNAL_ERROR,
                frame_type=QuicFrameType.PADDING,
                reason_phrase="Stateless reset",
            )
        self._close_begin(is_initiator=False, now=now)

    def _receive_version_negotiation_packet(
        self, header: QuicHeader, now: float
    ) -> None:
        """
        Handle a version negotiation packet.

        This is used in "Incompatible Version Negotiation", see:
        https://datatracker.ietf.org/doc/html/rfc9368#section-2.2
        """
        # Only clients process Version Negotiation, and once a Version
        # Negotiation packet has been acted upon, any further
        # such packets must be ignored.
        #
        # https://datatracker.ietf.org/doc/html/rfc9368#section-4
        if (
            self._is_client
            and self._state == QuicConnectionState.FIRSTFLIGHT
            and not self._version_negotiated_incompatible
            # A processed Retry counts as a processed packet (RFC 9000 section 6.2).
            and not self._retry_count
        ):
            if self._quic_logger is not None:
                self._quic_logger.log_event(
                    name="quic:packet_received",
                    data={
                        "frames": [],
                        "header": {
                            "packet_type": self._quic_logger.packet_type(
                                header.packet_type
                            ),
                            "scid": dump_cid(header.source_cid),
                            "dcid": dump_cid(header.destination_cid),
                        },
                        "raw": {"length": header.packet_length},
                    },
                )

            # Ignore any Version Negotiation packets that contain the
            # original version.
            #
            # https://datatracker.ietf.org/doc/html/rfc9368#section-4
            if self._version in header.supported_versions:
                self._logger.warning(
                    "Version negotiation packet contains protocol version %s",
                    pretty_protocol_version(self._version),
                )
                return

            # Look for a common protocol version.
            common = [
                x
                for x in self._configuration.supported_versions
                if x in header.supported_versions
            ]

            # Look for a common protocol version.
            chosen_version = common[0] if common else None
            if self._quic_logger is not None:
                self._quic_logger.log_event(
                    name="quic:version_information",
                    data=self._quic_logger.encode_version_information(
                        chosen_version=chosen_version,
                        client_versions=self._configuration.supported_versions,
                        server_versions=header.supported_versions,
                    ),
                )
            if chosen_version is None:
                self._logger.error("Could not find a common protocol version")
                self._close_event = events.ConnectionTerminated(
                    error_code=QuicErrorCode.INTERNAL_ERROR,
                    frame_type=QuicFrameType.PADDING,
                    reason_phrase="Could not find a common protocol version",
                )
                self._close_end()
                return
            self._loss.on_first_flight_rejected(now=now)
            self._packet_number = 0
            self._version = chosen_version
            self._version_negotiated_incompatible = True
            self._logger.info(
                "Retrying with protocol version %s",
                pretty_protocol_version(self._version),
            )
            self._connect(now=now)
        else:
            # Unexpected version negotiation packet.
            if self._quic_logger is not None:
                self._quic_logger.log_event(
                    name="quic:packet_dropped",
                    data={
                        "details": {"reason": "unexpected_packet"},
                        "trigger": "rejected",
                        "raw": {"length": header.packet_length},
                    },
                )

    def _replenish_connection_ids(self) -> None:
        """
        Generate new connection IDs.
        """
        while len(self._host_cids) < min(8, self._remote_active_connection_id_limit):
            self._host_cids.append(
                QuicConnectionId(
                    cid=os.urandom(self._configuration.connection_id_length),
                    sequence_number=self._host_cid_seq,
                    stateless_reset_token=os.urandom(16),
                )
            )
            self._host_cid_seq += 1

    def _report_stream_reset(
        self, event: events.StreamReset, stream: QuicStream
    ) -> None:
        """
        Report a reset which finished the receiving part of a stream.
        """
        self._events.append(event)
        # Data between the delivered offset and the final size will never be
        # delivered, so it counts as consumed (RFC 9000 section 4.5).
        self._local_max_data_consumed += (
            stream.receiver.highest_offset - stream.receiver.starting_offset()
        )

    def _retire_peer_cid(self, connection_id: QuicConnectionId) -> None:
        """
        Retire a destination connection ID.
        """
        self._logger.debug(
            "Retiring CID %s (%d) [%d]",
            dump_cid(connection_id.cid),
            connection_id.sequence_number,
            len(self._retire_connection_ids) + 1,
        )
        self._retire_connection_ids.append(connection_id.sequence_number)

    def _promote_network_path(self, network_path: QuicNetworkPath) -> None:
        """
        Make a network path the active one.

        Each path has its own MTU (RFC 9000 section 14.2), so path MTU discovery
        starts again.
        """
        self._network_paths.remove(network_path)
        self._network_paths.insert(0, network_path)
        if self._path_mtu_discovery_enabled:
            self._loss.path_mtu_discovery = None
            self._set_max_datagram_size(SMALLEST_MAX_DATAGRAM_SIZE)

    def _push_crypto_data(self) -> None:
        for epoch, buf in self._crypto_buffers.items():
            self._crypto_streams[epoch].sender.write(bytes(buf))
            buf.clear()

    def _send_mtu_probe(
        self, *, network_path: QuicNetworkPath, now: float, size: int
    ) -> list[tuple[bytes, NetworkAddress]]:
        """
        Send an MTU probe of the given size on the active path.
        """
        builder = QuicPacketBuilder(
            host_cid=self.host_cid,
            is_client=self._is_client,
            is_mtu_probe=True,
            max_datagram_size=size,
            packet_number=self._packet_number,
            peer_cid=self._peer_cid.cid,
            quic_logger=self._quic_logger,
            spin_bit=self._spin_bit,
            version=self._version,
        )
        builder.start_packet(QuicPacketType.ONE_RTT, self._cryptos[tls.Epoch.ONE_RTT])
        self._write_ping_frame(builder, comment="MTU probe")
        self._loss._pacer.update_after_send(now=now)
        return self._flush_builder(
            builder=builder,
            network_path=network_path,
            peer_cid=self._peer_cid.cid,
            now=now,
        )

    def _send_probe(self, probes: int) -> None:
        self._probe_pending = True
        self._second_probe_pending = probes > 1

    def _parse_transport_parameters(
        self, extensions: Iterable[tls.Extension], from_session_ticket: bool = False
    ) -> QuicTransportParameters:
        """
        Decode and validate remote transport parameters from TLS extensions,
        without storing them.

        `from_session_ticket` is `True` when restoring saved transport parameters,
        and `False` when handling received transport parameters.

        :raises QuicConnectionError: If they are missing, malformed or invalid.
        """

        try:
            quic_transport_parameters = get_transport_parameters(extensions)
        except KeyError:
            raise QuicConnectionError(
                error_code=QuicErrorCode.CRYPTO_ERROR
                + tls.AlertDescription.missing_extension,
                frame_type=self._crypto_frame_type,
                reason_phrase="No QUIC transport parameters received",
            )
        except ValueError:
            raise QuicConnectionError(
                error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                frame_type=QuicFrameType.CRYPTO,
                reason_phrase="Could not parse QUIC transport parameters",
            )

        # log event
        if self._quic_logger is not None and not from_session_ticket:
            self._quic_logger.log_event(
                name="quic:parameters_set",
                data=self._quic_logger.encode_transport_parameters(
                    initiator="remote", parameters=quic_transport_parameters
                ),
            )

        # Validate remote parameters.
        if not self._is_client:
            for attr in [
                "original_destination_connection_id",
                "preferred_address",
                "retry_source_connection_id",
                "stateless_reset_token",
            ]:
                if getattr(quic_transport_parameters, attr) is not None:
                    raise QuicConnectionError(
                        error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                        frame_type=QuicFrameType.CRYPTO,
                        reason_phrase=f"{attr} is not allowed for clients",
                    )

        if not from_session_ticket:
            if (
                quic_transport_parameters.initial_source_connection_id
                != self._remote_initial_source_connection_id
            ):
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="initial_source_connection_id does not match",
                )
            if self._is_client and (
                quic_transport_parameters.original_destination_connection_id
                != self._original_destination_connection_id
            ):
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="original_destination_connection_id does not match",
                )
            if self._is_client and (
                quic_transport_parameters.retry_source_connection_id
                != self._retry_source_connection_id
            ):
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="retry_source_connection_id does not match",
                )
            # RFC 9000 section 18.2 forbids a preferred address when the server
            # uses a zero-length connection ID.
            if (
                self._is_client
                and quic_transport_parameters.preferred_address is not None
                and not self._remote_initial_source_connection_id
            ):
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase=(
                        "preferred_address is not allowed "
                        "with a zero-length connection ID"
                    ),
                )
            if (
                quic_transport_parameters.active_connection_id_limit is not None
                and quic_transport_parameters.active_connection_id_limit < 2
            ):
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="active_connection_id_limit must be no less than 2",
                )
            if (
                quic_transport_parameters.ack_delay_exponent is not None
                and quic_transport_parameters.ack_delay_exponent > 20
            ):
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="ack_delay_exponent must be <= 20",
                )
            if (
                quic_transport_parameters.max_ack_delay is not None
                and quic_transport_parameters.max_ack_delay >= 2**14
            ):
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="max_ack_delay must be < 2^14",
                )
            for attr in ["initial_max_streams_bidi", "initial_max_streams_uni"]:
                value = getattr(quic_transport_parameters, attr)
                if value is not None and value > STREAM_COUNT_MAX:
                    raise QuicConnectionError(
                        error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                        frame_type=QuicFrameType.CRYPTO,
                        reason_phrase=f"{attr} cannot exceed 2^60",
                    )
            if quic_transport_parameters.max_udp_payload_size is not None and (
                quic_transport_parameters.max_udp_payload_size
                < SMALLEST_MAX_DATAGRAM_SIZE
            ):
                raise QuicConnectionError(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase=(
                        f"max_udp_payload_size must be >= {SMALLEST_MAX_DATAGRAM_SIZE}"
                    ),
                )

            # Validate Version Information extension.
            #
            # https://datatracker.ietf.org/doc/html/rfc9368#section-4
            if quic_transport_parameters.version_information is not None:
                version_information = quic_transport_parameters.version_information

                # If a server receives Version Information where the Chosen Version
                # is not included in Available Versions, it MUST treat is as a
                # parsing failure.
                if (
                    not self._is_client
                    and version_information.chosen_version
                    not in version_information.available_versions
                ):
                    raise QuicConnectionError(
                        error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                        frame_type=QuicFrameType.CRYPTO,
                        reason_phrase=(
                            "version_information's chosen_version is not included "
                            "in available_versions"
                        ),
                    )

                # Validate that the Chosen Version matches the version in use for the
                # connection.
                if version_information.chosen_version != self._crypto_packet_version:
                    raise QuicConnectionError(
                        error_code=QuicErrorCode.VERSION_NEGOTIATION_ERROR,
                        frame_type=QuicFrameType.CRYPTO,
                        reason_phrase=(
                            "version_information's chosen_version does not match "
                            "the version in use"
                        ),
                    )

        return quic_transport_parameters

    def _apply_transport_parameters(
        self,
        quic_transport_parameters: QuicTransportParameters,
        *,
        from_session_ticket: bool = False,
    ) -> None:
        """
        Store remote transport parameters, which _parse_transport_parameters()
        has validated.

        `from_session_ticket` is `True` when restoring saved transport parameters,
        and `False` when handling received transport parameters.
        """
        if not from_session_ticket:
            if quic_transport_parameters.ack_delay_exponent is not None:
                self._remote_ack_delay_exponent = (
                    quic_transport_parameters.ack_delay_exponent
                )
            if quic_transport_parameters.max_ack_delay is not None:
                self._loss.max_ack_delay = (
                    quic_transport_parameters.max_ack_delay / 1000.0
                )
            if (
                self._is_client
                and self._peer_cid.sequence_number == 0
                and quic_transport_parameters.stateless_reset_token is not None
            ):
                self._peer_cid.stateless_reset_token = (
                    quic_transport_parameters.stateless_reset_token
                )
            preferred_address = quic_transport_parameters.preferred_address
            if self._is_client and preferred_address is not None:
                # The connection ID in the preferred address has sequence number 1,
                # and the client may use it on any path.
                self._peer_cid_available.append(
                    QuicConnectionId(
                        cid=preferred_address.connection_id,
                        sequence_number=1,
                        stateless_reset_token=preferred_address.stateless_reset_token,
                    )
                )
                self._peer_cid_sequence_numbers.add(1)
                # Migrating is optional (RFC 9000 section 9.6.1).
                if self._configuration.migrate_to_preferred_address:
                    self._remote_preferred_address = preferred_address
            self._remote_version_information = (
                quic_transport_parameters.version_information
            )

        # The handshake's parameters replace those of the session ticket, so limits
        # which are absent get their default value (RFC 9000 section 18.2).
        self._remote_active_connection_id_limit = (
            quic_transport_parameters.active_connection_id_limit or 2
        )
        # A peer which advertises 0, or nothing, has no preference (RFC 9000
        # section 10.1).
        if quic_transport_parameters.max_idle_timeout:
            self._remote_max_idle_timeout = (
                quic_transport_parameters.max_idle_timeout / 1000.0
            )
        else:
            self._remote_max_idle_timeout = None
        self._remote_max_datagram_frame_size = (
            quic_transport_parameters.max_datagram_frame_size
        )
        if not from_session_ticket:
            # Only a server which accepts 0-RTT data must keep the limit stored in
            # the session ticket (RFC 9221 section 3).
            self._discard_oversized_datagrams()
        if quic_transport_parameters.max_udp_payload_size is not None:
            self._remote_max_udp_payload_size = (
                quic_transport_parameters.max_udp_payload_size
            )
        self._remote_reset_stream_at = bool(quic_transport_parameters.reset_stream_at)
        for param in [
            "max_data",
            "max_stream_data_bidi_local",
            "max_stream_data_bidi_remote",
            "max_stream_data_uni",
            "max_streams_bidi",
            "max_streams_uni",
        ]:
            value = getattr(quic_transport_parameters, "initial_" + param)
            setattr(self, "_remote_" + param, value or 0)

        # Streams opened before the peer's limits were known can now be sent.
        self._unblock_streams(is_unidirectional=False)
        self._unblock_streams(is_unidirectional=True)

        # Streams a client could already send on, under the session ticket's
        # limits, get the server's new limits if higher (RFC 9000 section 7.4.1).
        # Blocked streams get them from _unblock_streams().
        if self._is_client and not from_session_ticket:
            for stream in self._streams.values():
                if (
                    stream_is_client_initiated(stream.stream_id)
                    and not stream.is_blocked
                ):
                    if stream_is_unidirectional(stream.stream_id):
                        limit = self._remote_max_stream_data_uni
                    else:
                        limit = self._remote_max_stream_data_bidi_remote
                    if limit > stream.max_stream_data_remote:
                        stream.max_stream_data_remote = limit

    def _send_probing_frames(
        self, network_path: QuicNetworkPath, now: float
    ) -> list[tuple[bytes, NetworkAddress]]:
        """
        Send probing frames on a path being validated, using the connection ID
        reserved for it.

        Non-probing frames must not be sent to an address before it is validated,
        see RFC 9000 section 21.5.3.
        """
        assert network_path.peer_cid is not None
        builder = QuicPacketBuilder(
            host_cid=self.host_cid,
            is_client=self._is_client,
            max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
            packet_number=self._packet_number,
            peer_cid=network_path.peer_cid.cid,
            quic_logger=self._quic_logger,
            version=self._version,
        )

        # Probing frames are not limited by congestion control. A client sends its
        # PATH_CHALLENGE to the server's preferred address without waiting for
        # data from it. Anything else sent to an address which is not validated is
        # subject to the anti-amplification limit.
        if not network_path.is_validated and (
            network_path.local_challenge_sent or not self._is_client
        ):
            builder.max_total_bytes = (
                network_path.bytes_received * 3 - network_path.bytes_sent
            )

        try:
            builder.start_packet(
                QuicPacketType.ONE_RTT, self._cryptos[tls.Epoch.ONE_RTT]
            )

            # PATH_CHALLENGE, unless the path is already validated, so a client
            # does not migrate back to the server's original address (RFC 9000
            # section 9.6.1).
            if not (network_path.is_validated or network_path.local_challenge_sent):
                self._write_path_challenge_frame(
                    builder=builder, network_path=network_path
                )

            # PATH_RESPONSE, on the path where the PATH_CHALLENGE was received.
            while network_path.remote_challenges:
                self._write_path_response_frame(
                    builder=builder, challenge=network_path.remote_challenges[0]
                )
                network_path.remote_challenges.popleft()
        except QuicPacketBuilderStop:
            pass

        return self._flush_builder(
            builder=builder,
            network_path=network_path,
            peer_cid=network_path.peer_cid.cid,
            now=now,
        )

    def _rewind_streams(self) -> None:
        """
        Prepare a client's streams to be sent from the start, as the server did not
        process any 0-RTT packet (RFC 9001 section 4.6.2).

        The streams are blocked until the server's limits are applied, which may be
        lower than those of the session ticket.
        """
        self._loss.on_early_data_rejected(
            now=self._crypto_packet_time, space=self._spaces[tls.Epoch.ONE_RTT]
        )
        self._remote_max_data_used = 0
        self._streams_blocked_bidi.clear()
        self._streams_blocked_uni.clear()
        for stream in self._streams.values():
            stream.is_blocked = True
            stream.sender.highest_offset = 0
            if stream_is_unidirectional(stream.stream_id):
                self._streams_blocked_uni.append(stream)
            else:
                self._streams_blocked_bidi.append(stream)
        self._streams_blocked_pending = True

    def _serialize_transport_parameters(self) -> bytes:
        quic_transport_parameters = QuicTransportParameters(
            ack_delay_exponent=self._local_ack_delay_exponent,
            active_connection_id_limit=self._local_active_connection_id_limit,
            max_idle_timeout=int(self._configuration.idle_timeout * 1000),
            initial_max_data=self._local_max_data.value,
            initial_max_stream_data_bidi_local=self._local_max_stream_data_bidi_local,
            initial_max_stream_data_bidi_remote=self._local_max_stream_data_bidi_remote,
            initial_max_stream_data_uni=self._local_max_stream_data_uni,
            initial_max_streams_bidi=self._local_max_streams_bidi.value,
            initial_max_streams_uni=self._local_max_streams_uni.value,
            initial_source_connection_id=self._local_initial_source_connection_id,
            max_ack_delay=25,
            max_datagram_frame_size=self._configuration.max_datagram_frame_size,
            quantum_readiness=(
                b"Q" * SMALLEST_MAX_DATAGRAM_SIZE
                if self._configuration.quantum_readiness_test
                else None
            ),
            stateless_reset_token=self._host_cids[0].stateless_reset_token,
            version_information=QuicVersionInformation(
                chosen_version=self._version,
                available_versions=self._configuration.supported_versions,
            ),
            reset_stream_at=self._configuration.reliable_stream_reset,
        )
        if not self._is_client:
            quic_transport_parameters.original_destination_connection_id = (
                self._original_destination_connection_id
            )
            quic_transport_parameters.retry_source_connection_id = (
                self._retry_source_connection_id
            )

        # log event
        if self._quic_logger is not None:
            self._quic_logger.log_event(
                name="quic:parameters_set",
                data=self._quic_logger.encode_transport_parameters(
                    initiator="local", parameters=quic_transport_parameters
                ),
            )

        buf = BufferWriter()
        push_quic_transport_parameters(buf, quic_transport_parameters)
        return bytes(buf)

    def _set_max_datagram_size(self, max_datagram_size: int) -> None:
        """
        Change the maximum size of the datagrams sent on the active path.
        """
        if max_datagram_size == self._max_datagram_size:
            return

        self._logger.debug(
            "Maximum datagram size changed from %d to %d",
            self._max_datagram_size,
            max_datagram_size,
        )
        if self._quic_logger is not None:
            self._quic_logger.log_event(
                name="quic:mtu_updated",
                data={"new": max_datagram_size, "old": self._max_datagram_size},
            )
        self._max_datagram_size = max_datagram_size
        self._loss.update_max_datagram_size(max_datagram_size=max_datagram_size)
        self._discard_oversized_datagrams()

    def _set_state(self, state: QuicConnectionState) -> None:
        self._logger.debug("%s -> %s", self._state, state)
        self._state = state

    def _stream_can_receive(self, stream_id: int) -> bool:
        return stream_is_client_initiated(
            stream_id
        ) != self._is_client or not stream_is_unidirectional(stream_id)

    def _stream_can_send(self, stream_id: int) -> bool:
        return stream_is_client_initiated(
            stream_id
        ) == self._is_client or not stream_is_unidirectional(stream_id)

    def _stream_is_discarded(self, stream_id: int) -> bool:
        """
        Return whether the stream was opened and its state since discarded.
        """
        if stream_is_client_initiated(stream_id) != self._is_client:
            is_opened = stream_id // 4 < self._stream_limit(stream_id).used
        elif stream_is_unidirectional(stream_id):
            is_opened = stream_id < self._local_next_stream_id_uni
        else:
            is_opened = stream_id < self._local_next_stream_id_bidi
        return is_opened and stream_id not in self._streams

    def _stream_limit(self, stream_id: int) -> Limit:
        """
        Return the limit on streams of this type which the peer can open.
        """
        if stream_is_unidirectional(stream_id):
            return self._local_max_streams_uni
        else:
            return self._local_max_streams_bidi

    def _unblock_streams(self, is_unidirectional: bool) -> None:
        if is_unidirectional:
            max_stream_data_remote = self._remote_max_stream_data_uni
            max_streams = self._remote_max_streams_uni
            streams_blocked = self._streams_blocked_uni
        else:
            max_stream_data_remote = self._remote_max_stream_data_bidi_remote
            max_streams = self._remote_max_streams_bidi
            streams_blocked = self._streams_blocked_bidi

        while streams_blocked and streams_blocked[0].stream_id // 4 < max_streams:
            stream = streams_blocked.pop(0)
            stream.is_blocked = False
            stream.max_stream_data_remote = max_stream_data_remote

        if not self._streams_blocked_bidi and not self._streams_blocked_uni:
            self._streams_blocked_pending = False

    def _update_traffic_key(
        self,
        direction: tls.Direction,
        epoch: tls.Epoch,
        cipher_suite: tls.CipherSuite,
        secret: bytes,
    ) -> None:
        """
        Callback which is invoked by the TLS engine when new traffic keys are
        available.
        """
        # For clients, determine the negotiated protocol version.
        if (
            self._is_client
            and self._crypto_packet_version is not None
            and not self._version_negotiated_compatible
        ):
            self._version = self._crypto_packet_version
            self._version_negotiated_compatible = True
            self._logger.info(
                "Negotiated protocol version %s", pretty_protocol_version(self._version)
            )

        secrets_log_file = self._configuration.secrets_log_file
        if secrets_log_file is not None:
            label_row = self._is_client == (direction == tls.Direction.DECRYPT)
            label = SECRETS_LABELS[label_row][epoch.value]
            secrets_log_file.write(
                f"{label} {self.tls.client_random.hex()} {secret.hex()}\n"
            )
            secrets_log_file.flush()

        crypto = self._cryptos[epoch]
        if direction == tls.Direction.ENCRYPT:
            crypto.send.setup(
                cipher_suite=cipher_suite, secret=secret, version=self._version
            )

            # Clients should discard 0-RTT keys once they install 1-RTT keys
            # (RFC 9001 section 4.9.3).
            if (
                self._is_client
                and epoch == tls.Epoch.ONE_RTT
                and self._cryptos[tls.Epoch.ZERO_RTT].send.is_valid()
            ):
                self._cryptos[tls.Epoch.ZERO_RTT].send.teardown()

            # The client's 0-RTT packets are over, so the server's transport
            # parameters apply (RFC 9000 section 7.4.1).
            if (
                self._is_client
                and epoch == tls.Epoch.ONE_RTT
                and self._pending_server_transport_parameters is not None
            ):
                if not self.tls.early_data_accepted:
                    self._rewind_streams()
                self._apply_transport_parameters(
                    self._pending_server_transport_parameters
                )
                self._pending_server_transport_parameters = None
        else:
            # TLS now reads from this encryption level, and must have consumed all
            # the data from the previous one (RFC 9001 section 4.1.3). There are no
            # CRYPTO frames in 0-RTT packets.
            if epoch != tls.Epoch.ZERO_RTT:
                receiver = self._crypto_streams[self._crypto_receive_epoch].receiver
                if (
                    self.tls.has_unprocessed_data
                    or receiver.highest_offset > receiver.starting_offset()
                ):
                    raise QuicConnectionError(
                        error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                        frame_type=self._crypto_frame_type,
                        reason_phrase="CRYPTO data left at the previous "
                        "encryption level",
                    )
                self._crypto_receive_epoch = epoch

            crypto.recv.setup(
                cipher_suite=cipher_suite, secret=secret, version=self._version
            )

    def _add_network_path(self, network_path: QuicNetworkPath) -> None:
        if len(self._network_paths) >= MAX_NETWORK_PATHS:
            # Never evict the active path, and prefer evicting the oldest
            # unvalidated path so that validated paths remain available.
            candidates = self._network_paths[1:]
            evicted = next(
                (path for path in candidates if not path.is_validated), candidates[0]
            )
            self._network_paths.remove(evicted)
            self._logger.debug("Network path %s evicted", evicted.addr)
            if evicted.peer_cid is not None:
                self._retire_peer_cid(evicted.peer_cid)

        self._network_paths.append(network_path)

    def _use_reserved_peer_cid(self, network_path: QuicNetworkPath) -> None:
        """
        Switch to the peer connection ID reserved for a network path, retiring the
        current one.
        """
        assert network_path.peer_cid is not None
        self._retire_peer_cid(self._peer_cid)
        self._peer_cid = network_path.peer_cid
        network_path.peer_cid = None

        # RFC 9000 section 17.4 requires resetting the spin value when changing
        # the connection ID used on a network path.
        self._spin_bit = False

    def _write_application(
        self, builder: QuicPacketBuilder, network_path: QuicNetworkPath, now: float
    ) -> None:
        crypto_stream: QuicStream | None = None
        if self._cryptos[tls.Epoch.ONE_RTT].send.is_valid():
            crypto = self._cryptos[tls.Epoch.ONE_RTT]
            crypto_stream = self._crypto_streams[tls.Epoch.ONE_RTT]
            packet_type = QuicPacketType.ONE_RTT
        elif self._cryptos[tls.Epoch.ZERO_RTT].send.is_valid():
            crypto = self._cryptos[tls.Epoch.ZERO_RTT]
            packet_type = QuicPacketType.ZERO_RTT
        else:
            return
        space = self._spaces[tls.Epoch.ONE_RTT]

        while True:
            # apply pacing, except if we have ACKs to send
            if space.ack_at is None or space.ack_at >= now:
                self._pacing_at = self._loss._pacer.next_send_time(now=now)
                if self._pacing_at is not None:
                    break
            builder.start_packet(packet_type, crypto)

            # ACK, which a server sends for 0-RTT packets before the handshake
            # completes (RFC 9000 section 13.2.1), but not in 0-RTT packets.
            if (
                packet_type == QuicPacketType.ONE_RTT
                and space.ack_at is not None
                and space.ack_at <= now
            ):
                self._write_ack_frame(builder=builder, space=space, now=now)

            if self._handshake_complete:
                # PATH_CHALLENGE, while the active path is not validated, which only
                # happens on a server whose client migrated (RFC 9000 section 9.3).
                if not (network_path.is_validated or network_path.local_challenge_sent):
                    self._write_path_challenge_frame(
                        builder=builder, network_path=network_path
                    )

                    # RFC 9000 section 8.2.4 recommends abandoning path validation
                    # after three times the larger of the current PTO and the PTO
                    # of a new path, which uses the initial RTT.
                    if network_path.validation_deadline is None:
                        network_path.validation_deadline = now + 3 * max(
                            self._loss.get_probe_timeout(),
                            2 * self._configuration.initial_rtt,
                        )

                # HANDSHAKE_DONE
                if self._handshake_done_pending:
                    self._write_handshake_done_frame(builder=builder)
                    self._handshake_done_pending = False

                # PATH RESPONSE
                while len(network_path.remote_challenges) > 0:
                    self._write_path_response_frame(
                        builder=builder, challenge=network_path.remote_challenges[0]
                    )
                    network_path.remote_challenges.popleft()

                # NEW_CONNECTION_ID
                for connection_id in self._host_cids:
                    if not connection_id.was_sent:
                        self._write_new_connection_id_frame(
                            builder=builder, connection_id=connection_id
                        )

                # RETIRE_CONNECTION_ID
                for sequence_number in self._retire_connection_ids[:]:
                    self._write_retire_connection_id_frame(
                        builder=builder, sequence_number=sequence_number
                    )
                    self._retire_connection_ids.pop(0)

                # STREAMS_BLOCKED
                if self._streams_blocked_pending:
                    if self._streams_blocked_bidi:
                        self._write_streams_blocked_frame(
                            builder=builder,
                            frame_type=QuicFrameType.STREAMS_BLOCKED_BIDI,
                            limit=self._remote_max_streams_bidi,
                        )
                    if self._streams_blocked_uni:
                        self._write_streams_blocked_frame(
                            builder=builder,
                            frame_type=QuicFrameType.STREAMS_BLOCKED_UNI,
                            limit=self._remote_max_streams_uni,
                        )
                    self._streams_blocked_pending = False

                # MAX_DATA and MAX_STREAMS
                self._write_connection_limits(builder=builder, space=space)

            # stream-level limits
            for stream in self._streams_queue.values():
                self._write_stream_limits(builder=builder, space=space, stream=stream)

            # PING (user-request)
            if self._ping_pending:
                self._write_ping_frame(builder, self._ping_pending)
                self._ping_pending.clear()

            # PING (probe)
            if self._probe_pending:
                self._write_ping_frame(builder, comment="probe")
                self._probe_pending = False

            # CRYPTO
            if crypto_stream is not None and not crypto_stream.sender.buffer_is_empty:
                self._write_crypto_frame(
                    builder=builder, space=space, stream=crypto_stream
                )

            # DATAGRAM
            while self._datagrams_pending:
                try:
                    self._write_datagram_frame(
                        builder=builder,
                        data=self._datagrams_pending[0],
                        frame_type=QuicFrameType.DATAGRAM_WITH_LENGTH,
                    )
                    self._datagrams_pending.popleft()
                except QuicPacketBuilderStop:
                    break

            discarded = False
            for stream in list(self._streams_queue.values()):
                # Discard the stream if it is finished.
                if stream.is_finished:
                    self._logger.debug("Stream %d discarded", stream.stream_id)
                    del self._streams[stream.stream_id]
                    del self._streams_queue[stream.stream_id]
                    if stream_is_client_initiated(stream.stream_id) != self._is_client:
                        # Let the peer open a new stream for each one that
                        # closes (RFC 9000 section 4.6).
                        self._stream_limit(stream.stream_id).value += 1
                    discarded = True
                    continue

                # Any frame would open a stream the peer does not allow yet
                # (RFC 9000 section 4.6).
                if stream.is_blocked:
                    continue

                if stream.receiver.stop_pending:
                    # STOP_SENDING
                    self._write_stop_sending_frame(builder=builder, stream=stream)

                if stream.sender.reset_pending:
                    # RESET_STREAM or RESET_STREAM_AT
                    self._write_reset_stream_frame(builder=builder, stream=stream)
                if not stream.sender.buffer_is_empty:
                    # STREAM, which after a RESET_STREAM_AT only carries data
                    # up to the reliable size. The reset may be waiting for
                    # the credit this data makes the peer grant.
                    used = self._write_stream_frame(
                        builder=builder,
                        space=space,
                        stream=stream,
                        max_offset=min(
                            stream.sender.highest_offset
                            + self._remote_max_data
                            - self._remote_max_data_used,
                            stream.max_stream_data_remote,
                        ),
                    )
                    self._remote_max_data_used += used
                    if used > 0:
                        # Let the other streams send before this one does again.
                        del self._streams_queue[stream.stream_id]
                        self._streams_queue[stream.stream_id] = stream

                if not stream.is_pending:
                    del self._streams_queue[stream.stream_id]

            if builder.packet_is_empty:
                # Discarded streams may let the peer open new ones, which the next
                # packet announces with MAX_STREAMS.
                if not discarded:
                    break
            else:
                self._loss._pacer.update_after_send(now=now)

    def _write_handshake(
        self, builder: QuicPacketBuilder, epoch: tls.Epoch, now: float
    ) -> None:
        crypto = self._cryptos[epoch]
        if not crypto.send.is_valid():
            return

        crypto_stream = self._crypto_streams[epoch]
        space = self._spaces[epoch]

        while True:
            if epoch == tls.Epoch.INITIAL:
                packet_type = QuicPacketType.INITIAL
            else:
                packet_type = QuicPacketType.HANDSHAKE
            builder.start_packet(packet_type, crypto)

            # ACK
            if space.ack_at is not None:
                self._write_ack_frame(builder=builder, space=space, now=now)

            # CRYPTO
            if not crypto_stream.sender.buffer_is_empty:
                if self._write_crypto_frame(
                    builder=builder, space=space, stream=crypto_stream
                ):
                    self._probe_pending = False

            # PING (probe)
            if (
                self._probe_pending
                and not self._handshake_complete
                and (
                    epoch == tls.Epoch.HANDSHAKE
                    or not self._cryptos[tls.Epoch.HANDSHAKE].send.is_valid()
                )
            ):
                self._write_ping_frame(builder, comment="probe")
                self._probe_pending = False

            if builder.packet_is_empty:
                break

    def _write_ack_frame(
        self, builder: QuicPacketBuilder, space: QuicPacketSpace, now: float
    ) -> None:
        # calculate ACK delay
        ack_delay = now - space.largest_received_time
        ack_delay_encoded = int(ack_delay * 1000000) >> self._local_ack_delay_exponent

        buf = builder.start_frame(
            QuicFrameType.ACK,
            capacity=ACK_FRAME_CAPACITY,
            handler=self._on_ack_delivery,
            handler_args=(space, space.largest_received_packet),
        )
        ranges = push_ack_frame(
            buf, space.ack_queue, ack_delay_encoded, builder.remaining_buffer_space
        )
        space.ack_at = None

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_ack_frame(
                    ranges=list(space.ack_queue)[-ranges:], delay=ack_delay
                )
            )

        # Packets which only contain an ACK frame do not cause the peer to send an
        # ACK. Occasionally add a PING to elicit one (RFC 9000 section 13.2.4):
        # - If there are several ACK ranges, so that old ones can be dropped.
        # - If many sent packets are tracked, so that they can be forgotten. One
        #   PING in flight is enough.
        if (ranges > 1 and builder.packet_number % 8 == 0) or (
            space.ack_eliciting_in_flight == 0 and len(space.sent_packets) >= 20
        ):
            self._write_ping_frame(builder, comment="ACK-of-ACK trigger")

    def _write_connection_close_frame(
        self,
        builder: QuicPacketBuilder,
        epoch: tls.Epoch,
        error_code: int,
        frame_type: int | None,
        reason_phrase: str,
    ) -> None:
        # convert application-level close to transport-level close in early stages
        if frame_type is None and epoch in (tls.Epoch.INITIAL, tls.Epoch.HANDSHAKE):
            error_code = QuicErrorCode.APPLICATION_ERROR
            frame_type = QuicFrameType.PADDING
            reason_phrase = ""

        if frame_type is None:
            capacity = APPLICATION_CLOSE_FRAME_CAPACITY
        else:
            capacity = TRANSPORT_CLOSE_FRAME_CAPACITY

        # The frame cannot be split between packets (RFC 9000 section 19.19).
        reason_phrase = truncate_reason_phrase(
            reason_phrase, max_size=builder.remaining_buffer_space - capacity
        )
        reason_bytes = reason_phrase.encode("utf8")
        reason_length = len(reason_bytes)

        if frame_type is None:
            buf = builder.start_frame(
                QuicFrameType.APPLICATION_CLOSE, capacity=capacity + reason_length
            )
            buf.push_uint_var(error_code)
            buf.push_uint_var(reason_length)
            buf.push_bytes(reason_bytes)
        else:
            buf = builder.start_frame(
                QuicFrameType.TRANSPORT_CLOSE, capacity=capacity + reason_length
            )
            buf.push_uint_var(error_code)
            buf.push_uint_var(frame_type)
            buf.push_uint_var(reason_length)
            buf.push_bytes(reason_bytes)

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_connection_close_frame(
                    error_code=error_code,
                    frame_type=frame_type,
                    reason_phrase=reason_phrase,
                )
            )

    def _write_connection_limits(
        self, builder: QuicPacketBuilder, space: QuicPacketSpace
    ) -> None:
        """
        Raise MAX_DATA or MAX_STREAMS if needed.
        """
        # Credit follows the data delivered to the application, or acknowledged by
        # it under manual flow control, not the highest offset received (RFC 9000
        # section 4.1).
        max_data = self._local_max_data
        consumed = self._local_max_data_consumed
        if (max_data.value - consumed) * 2 < self._local_max_data_window:
            self._local_max_data_window = min(
                self._local_max_data_window * 2,
                self._configuration.max_data * MAX_WINDOW_GROWTH,
            )
            max_data.value = consumed + self._local_max_data_window
            self._logger.debug("Local %s raised to %d", max_data.name, max_data.value)

        for limit in (
            self._local_max_data,
            self._local_max_streams_bidi,
            self._local_max_streams_uni,
        ):
            if limit is not max_data and (
                limit.sent - limit.used >= limit.value - limit.sent
            ):
                # Batch MAX_STREAMS frames: wait until the peer has fewer streams
                # left to open (sent - used) than the update would grant (value - sent).
                continue
            if limit.value != limit.sent:
                buf = builder.start_frame(
                    limit.frame_type,
                    capacity=CONNECTION_LIMIT_FRAME_CAPACITY,
                    handler=self._on_connection_limit_delivery,
                    handler_args=(limit,),
                )
                buf.push_uint_var(limit.value)
                limit.sent = limit.value

                # log frame
                if self._quic_logger is not None:
                    builder.quic_logger_frames.append(
                        self._quic_logger.encode_connection_limit_frame(
                            frame_type=limit.frame_type,
                            maximum=limit.value,
                        )
                    )

    def _write_crypto_frame(
        self, builder: QuicPacketBuilder, space: QuicPacketSpace, stream: QuicStream
    ) -> bool:
        frame_overhead = 3 + size_uint_var(stream.sender.next_offset)
        frame = stream.sender.get_frame(builder.remaining_flight_space - frame_overhead)
        if frame is not None:
            buf = builder.start_frame(
                QuicFrameType.CRYPTO,
                capacity=frame_overhead,
                handler=stream.sender.on_data_delivery,
                handler_args=(frame.offset, frame.offset + len(frame.data), False),
            )
            buf.push_uint_var(frame.offset)
            buf.push_uint16(len(frame.data) | 0x4000)
            buf.push_bytes(frame.data)

            # log frame
            if self._quic_logger is not None:
                builder.quic_logger_frames.append(
                    self._quic_logger.encode_crypto_frame(frame)
                )
            return True

        return False

    def _write_datagram_frame(
        self, builder: QuicPacketBuilder, data: bytes, frame_type: QuicFrameType
    ) -> bool:
        """
        Write a DATAGRAM frame.

        Returns True if the frame was processed, False otherwise.
        """
        assert frame_type == QuicFrameType.DATAGRAM_WITH_LENGTH
        length = len(data)
        frame_size = 1 + size_uint_var(length) + length

        buf = builder.start_frame(frame_type, capacity=frame_size)
        buf.push_uint_var(length)
        buf.push_bytes(data)

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_datagram_frame(length=length)
            )

        return True

    def _write_handshake_done_frame(self, builder: QuicPacketBuilder) -> None:
        builder.start_frame(
            QuicFrameType.HANDSHAKE_DONE,
            capacity=HANDSHAKE_DONE_FRAME_CAPACITY,
            handler=self._on_handshake_done_delivery,
        )

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_handshake_done_frame()
            )

    def _write_new_connection_id_frame(
        self, builder: QuicPacketBuilder, connection_id: QuicConnectionId
    ) -> None:
        retire_prior_to = 0  # FIXME

        buf = builder.start_frame(
            QuicFrameType.NEW_CONNECTION_ID,
            capacity=NEW_CONNECTION_ID_FRAME_CAPACITY,
            handler=self._on_new_connection_id_delivery,
            handler_args=(connection_id,),
        )
        buf.push_uint_var(connection_id.sequence_number)
        buf.push_uint_var(retire_prior_to)
        buf.push_uint8(len(connection_id.cid))
        buf.push_bytes(connection_id.cid)
        buf.push_bytes(connection_id.stateless_reset_token)

        connection_id.was_sent = True
        if not connection_id.was_issued:
            connection_id.was_issued = True
            self._events.append(
                events.ConnectionIdIssued(connection_id=connection_id.cid)
            )

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_new_connection_id_frame(
                    connection_id=connection_id.cid,
                    retire_prior_to=retire_prior_to,
                    sequence_number=connection_id.sequence_number,
                    stateless_reset_token=connection_id.stateless_reset_token,
                )
            )

    def _write_path_challenge_frame(
        self, builder: QuicPacketBuilder, network_path: QuicNetworkPath
    ) -> None:
        buf = builder.start_frame(
            QuicFrameType.PATH_CHALLENGE,
            capacity=PATH_CHALLENGE_FRAME_CAPACITY,
            handler=self._on_path_challenge_delivery,
            handler_args=(network_path,),
        )
        challenge = os.urandom(8)
        buf.push_bytes(challenge)

        # Record the challenge once the frame is written, see `start_frame`.
        network_path.local_challenges.append(challenge)
        network_path.local_challenge_sent = True

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_path_challenge_frame(data=challenge)
            )

    def _write_path_response_frame(
        self, builder: QuicPacketBuilder, challenge: bytes
    ) -> None:
        buf = builder.start_frame(
            QuicFrameType.PATH_RESPONSE, capacity=PATH_RESPONSE_FRAME_CAPACITY
        )
        buf.push_bytes(challenge)

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_path_response_frame(data=challenge)
            )

    def _write_ping_frame(
        self, builder: QuicPacketBuilder, uids: list[int] = [], comment: str = ""
    ) -> None:
        builder.start_frame(
            QuicFrameType.PING,
            capacity=PING_FRAME_CAPACITY,
            handler=self._on_ping_delivery,
            handler_args=(tuple(uids),),
        )
        self._logger.debug(
            "Sending PING%s in packet %d",
            f" ({comment})" if comment else "",
            builder.packet_number,
        )

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(self._quic_logger.encode_ping_frame())

    def _write_reset_stream_frame(
        self,
        builder: QuicPacketBuilder,
        stream: QuicStream,
    ) -> None:
        # The final size counts towards flow control limits
        # (draft-ietf-quic-reliable-stream-reset section 4).
        final_size = stream.sender.reset_final_size
        newly_sent = final_size - stream.sender.highest_offset
        if (
            final_size > stream.max_stream_data_remote
            or self._remote_max_data_used + newly_sent > self._remote_max_data
        ):
            return

        reliable_size = stream.sender.reset_reliable_size
        if reliable_size:
            frame_type = QuicFrameType.RESET_STREAM_AT
            capacity = RESET_STREAM_AT_FRAME_CAPACITY
        else:
            frame_type = QuicFrameType.RESET_STREAM
            capacity = RESET_STREAM_FRAME_CAPACITY
        buf = builder.start_frame(
            frame_type=frame_type,
            capacity=capacity,
            handler=self._on_stream_reset_delivery,
            handler_args=(stream, reliable_size),
        )
        frame = stream.sender.get_reset_frame()
        self._remote_max_data_used += newly_sent
        buf.push_uint_var(frame.stream_id)
        buf.push_uint_var(frame.error_code)
        buf.push_uint_var(frame.final_size)
        if frame.reliable_size is not None:
            buf.push_uint_var(frame.reliable_size)

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_reset_stream_frame(
                    error_code=frame.error_code,
                    final_size=frame.final_size,
                    reliable_size=frame.reliable_size,
                    stream_id=frame.stream_id,
                )
            )

    def _write_retire_connection_id_frame(
        self, builder: QuicPacketBuilder, sequence_number: int
    ) -> None:
        buf = builder.start_frame(
            QuicFrameType.RETIRE_CONNECTION_ID,
            capacity=RETIRE_CONNECTION_ID_CAPACITY,
            handler=self._on_retire_connection_id_delivery,
            handler_args=(sequence_number,),
        )
        buf.push_uint_var(sequence_number)

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_retire_connection_id_frame(sequence_number)
            )

    def _write_stop_sending_frame(
        self,
        builder: QuicPacketBuilder,
        stream: QuicStream,
    ) -> None:
        buf = builder.start_frame(
            frame_type=QuicFrameType.STOP_SENDING,
            capacity=STOP_SENDING_FRAME_CAPACITY,
            handler=self._on_stop_sending_delivery,
            handler_args=(stream,),
        )
        frame = stream.receiver.get_stop_frame()
        buf.push_uint_var(frame.stream_id)
        buf.push_uint_var(frame.error_code)

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_stop_sending_frame(
                    error_code=frame.error_code, stream_id=frame.stream_id
                )
            )

    def _write_stream_frame(
        self,
        builder: QuicPacketBuilder,
        space: QuicPacketSpace,
        stream: QuicStream,
        max_offset: int,
    ) -> int:
        # the frame data size is constrained by our peer's MAX_DATA and
        # the space available in the current packet
        frame_overhead = (
            3
            + size_uint_var(stream.stream_id)
            + (
                size_uint_var(stream.sender.next_offset)
                if stream.sender.next_offset
                else 0
            )
        )
        previous_send_highest = stream.sender.highest_offset
        frame = stream.sender.get_frame(
            builder.remaining_flight_space - frame_overhead, max_offset
        )

        if frame is not None:
            frame_type = QuicFrameType.STREAM_BASE | 2  # length
            if frame.offset:
                frame_type |= 4
            if frame.fin:
                frame_type |= 1
            buf = builder.start_frame(
                frame_type,
                capacity=frame_overhead,
                handler=self._on_stream_data_delivery,
                handler_args=(
                    stream,
                    frame.offset,
                    frame.offset + len(frame.data),
                    frame.fin,
                ),
            )
            buf.push_uint_var(stream.stream_id)
            if frame.offset:
                buf.push_uint_var(frame.offset)
            buf.push_uint16(len(frame.data) | 0x4000)
            buf.push_bytes(frame.data)

            # log frame
            if self._quic_logger is not None:
                builder.quic_logger_frames.append(
                    self._quic_logger.encode_stream_frame(
                        frame=frame, stream_id=stream.stream_id
                    )
                )

            return stream.sender.highest_offset - previous_send_highest
        else:
            return 0

    def _write_stream_limits(
        self, builder: QuicPacketBuilder, space: QuicPacketSpace, stream: QuicStream
    ) -> None:
        """
        Raise MAX_STREAM_DATA if needed.

        The only case where `stream.max_stream_data_local` is zero is for
        locally created unidirectional streams. We skip such streams to avoid
        spurious logging.
        """
        # The peer needs no more credit (RFC 9000 section 13.3).
        if stream.receiver.final_size is not None:
            return

        # Credit follows the data delivered to the application, or acknowledged by
        # it under manual flow control, not the highest offset received (RFC 9000
        # section 4.1).
        if self._manual_flow_control:
            consumed = stream.max_stream_data_local_consumed
        else:
            consumed = stream.receiver.starting_offset()
        if (
            stream.max_stream_data_local
            and (stream.max_stream_data_local - consumed) * 2
            < stream.max_stream_data_local_window
        ):
            stream.max_stream_data_local_window = min(
                stream.max_stream_data_local_window * 2,
                self._configuration.max_stream_data * MAX_WINDOW_GROWTH,
            )
            stream.max_stream_data_local = (
                consumed + stream.max_stream_data_local_window
            )
            self._logger.debug(
                "Stream %d local max_stream_data raised to %d",
                stream.stream_id,
                stream.max_stream_data_local,
            )
        if stream.max_stream_data_local_sent != stream.max_stream_data_local:
            buf = builder.start_frame(
                QuicFrameType.MAX_STREAM_DATA,
                capacity=MAX_STREAM_DATA_FRAME_CAPACITY,
                handler=self._on_max_stream_data_delivery,
                handler_args=(stream,),
            )
            buf.push_uint_var(stream.stream_id)
            buf.push_uint_var(stream.max_stream_data_local)
            stream.max_stream_data_local_sent = stream.max_stream_data_local

            # log frame
            if self._quic_logger is not None:
                builder.quic_logger_frames.append(
                    self._quic_logger.encode_max_stream_data_frame(
                        maximum=stream.max_stream_data_local, stream_id=stream.stream_id
                    )
                )

    def _write_streams_blocked_frame(
        self, builder: QuicPacketBuilder, frame_type: QuicFrameType, limit: int
    ) -> None:
        buf = builder.start_frame(frame_type, capacity=STREAMS_BLOCKED_CAPACITY)
        buf.push_uint_var(limit)

        # log frame
        if self._quic_logger is not None:
            builder.quic_logger_frames.append(
                self._quic_logger.encode_streams_blocked_frame(
                    is_unidirectional=frame_type == QuicFrameType.STREAMS_BLOCKED_UNI,
                    limit=limit,
                )
            )
