from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..buffer import BufferWriteError, BufferWriter, size_uint_var
from ..tls import Epoch
from .crypto import CryptoPair
from .logger import QuicLoggerTrace
from .packet import (
    NON_ACK_ELICITING_FRAME_TYPES,
    NON_IN_FLIGHT_FRAME_TYPES,
    PACKET_FIXED_BIT,
    PACKET_NUMBER_MAX_SIZE,
    QuicFrameType,
    QuicPacketType,
    encode_long_header_first_byte,
)

PACKET_LENGTH_SEND_SIZE = 2
PACKET_NUMBER_SEND_SIZE = 2


QuicDeliveryHandler = Callable[..., None]


class QuicDeliveryState(Enum):
    ACKED = 0
    LOST = 1


@dataclass(kw_only=True)
class QuicSentPacket:
    delivery_handlers: list[tuple[QuicDeliveryHandler, Any]] = field(
        default_factory=list
    )
    epoch: Epoch
    in_flight: bool
    is_ack_eliciting: bool
    is_crypto_packet: bool
    is_mtu_probe: bool = False
    packet_number: int
    packet_type: QuicPacketType
    quic_logger_frames: list[dict] = field(default_factory=list)
    sent_bytes: int = 0
    sent_time: float | None = None


class QuicPacketBuilderStop(Exception):
    pass


class QuicPacketBuilder:
    """
    Helper for building QUIC packets.
    """

    def __init__(
        self,
        *,
        host_cid: bytes,
        is_client: bool,
        is_mtu_probe: bool = False,
        max_datagram_size: int,
        packet_number: int = 0,
        peer_cid: bytes,
        peer_token: bytes = b"",
        quic_logger: QuicLoggerTrace | None = None,
        spin_bit: bool = False,
        version: int,
    ):
        # Whether there is any ACK-eliciting frame other than PING.
        self.has_data = False
        self.max_flight_bytes: int | None = None
        self.max_total_bytes: int | None = None
        self.quic_logger_frames: list[dict] | None = None

        self._host_cid = host_cid
        self._is_client = is_client
        self._is_mtu_probe = is_mtu_probe
        self._peer_cid = peer_cid
        self._peer_token = peer_token
        self._quic_logger = quic_logger
        self._spin_bit = spin_bit
        self._version = version

        # assembled datagrams and packets
        self._datagrams: list[bytes] = []
        self._datagram = b""
        self._datagram_flight_bytes = 0
        self._datagram_init = True
        self._datagram_needs_padding = False
        self._packets: list[QuicSentPacket] = []
        self._flight_bytes = 0
        self._total_bytes = 0

        # current packet
        self._header_size = 0
        self._packet: QuicSentPacket | None = None
        self._packet_buffer_space = 0
        self._packet_crypto: CryptoPair | None = None
        self._packet_flight_space = 0
        self._packet_number = packet_number
        self._packet_payload = BufferWriter()
        self._packet_type: QuicPacketType | None = None

        self._buffer_capacity = max_datagram_size
        self._flight_capacity = max_datagram_size

    @property
    def packet_is_empty(self) -> bool:
        """
        Returns `True` if the current packet is empty.
        """
        assert self._packet is not None
        return not self._packet_payload

    @property
    def packet_number(self) -> int:
        """
        Returns the packet number for the next packet.
        """
        return self._packet_number

    @property
    def remaining_buffer_space(self) -> int:
        """
        Returns the remaining number of bytes which can be used in
        the current packet.
        """
        return self._packet_buffer_space - len(self._packet_payload)

    @property
    def remaining_flight_space(self) -> int:
        """
        Returns the remaining number of bytes which can be used in
        the current packet.
        """
        return self._packet_flight_space - len(self._packet_payload)

    def flush(self) -> tuple[list[bytes], list[QuicSentPacket]]:
        """
        Returns the assembled datagrams.
        """
        if self._packet is not None:
            self._end_packet()
        self._flush_current_datagram()

        datagrams = self._datagrams
        packets = self._packets
        self._datagrams = []
        self._packets = []
        return datagrams, packets

    def start_frame(
        self,
        frame_type: int,
        capacity: int = 1,
        handler: QuicDeliveryHandler | None = None,
        handler_args: Sequence[Any] = [],
    ) -> BufferWriter:
        """
        Starts a new frame, which needs at least `capacity` bytes.

        If the current packet has less space left, or if the frame counts towards
        bytes in flight and the congestion window has less room left,
        `QuicPacketBuilderStop` is raised before anything is written. Once this
        method returns, the frame is part of a packet returned by `flush`, so callers
        should only update state related to the frame after this call.
        """
        # The first frame must leave room for the padding which lets header
        # protection sample enough bytes (RFC 9001 section 5.4.2).
        if self.packet_is_empty:
            capacity = max(capacity, PACKET_NUMBER_MAX_SIZE - PACKET_NUMBER_SEND_SIZE)

        if self.remaining_buffer_space < capacity or (
            frame_type not in NON_IN_FLIGHT_FRAME_TYPES
            and self.remaining_flight_space < capacity
        ):
            raise QuicPacketBuilderStop

        self._packet_payload.push_uint_var(frame_type)
        if frame_type not in NON_ACK_ELICITING_FRAME_TYPES:
            self._packet.is_ack_eliciting = True
            if frame_type != QuicFrameType.PING:
                self.has_data = True
        if frame_type not in NON_IN_FLIGHT_FRAME_TYPES:
            self._packet.in_flight = True
        if frame_type == QuicFrameType.CRYPTO:
            self._packet.is_crypto_packet = True
        if frame_type in (QuicFrameType.PATH_CHALLENGE, QuicFrameType.PATH_RESPONSE):
            # Datagrams containing PATH_CHALLENGE or PATH_RESPONSE frames must be
            # expanded to at least 1200 bytes, unless the anti-amplification limit
            # prevents it, see RFC 9000 sections 8.2.1 and 8.2.2.
            self._datagram_needs_padding = True
        if handler is not None:
            self._packet.delivery_handlers.append((handler, handler_args))
        return self._packet_payload

    def start_packet(self, packet_type: QuicPacketType, crypto: CryptoPair) -> None:
        """
        Starts a new packet.
        """
        assert packet_type in (
            QuicPacketType.INITIAL,
            QuicPacketType.HANDSHAKE,
            QuicPacketType.ZERO_RTT,
            QuicPacketType.ONE_RTT,
        ), "Invalid packet type"

        # finish previous datagram
        if self._packet is not None:
            self._end_packet()

        # if there is too little space remaining, start a new datagram
        # FIXME: the limit is arbitrary!
        packet_start = len(self._datagram)
        if self._buffer_capacity - packet_start < 128:
            self._flush_current_datagram()
            packet_start = 0

        # A short header packet would have to pad the datagram with PADDING
        # frames, which are congestion controlled (RFC 9002 section 2), so if
        # the congestion window cannot cover them, start a new datagram.
        if (
            packet_type == QuicPacketType.ONE_RTT
            and self._datagram_needs_padding
            and self._flight_capacity < self._buffer_capacity
        ):
            self._flush_current_datagram()
            packet_start = 0

        # initialize datagram if needed
        if self._datagram_init:
            if self.max_total_bytes is not None:
                remaining_total_bytes = self.max_total_bytes - self._total_bytes
                if remaining_total_bytes < self._buffer_capacity:
                    self._buffer_capacity = remaining_total_bytes

            self._flight_capacity = self._buffer_capacity
            if self.max_flight_bytes is not None:
                remaining_flight_bytes = self.max_flight_bytes - self._flight_bytes
                if remaining_flight_bytes < self._flight_capacity:
                    self._flight_capacity = remaining_flight_bytes
            self._datagram_flight_bytes = 0
            self._datagram_init = False
            self._datagram_needs_padding = self._is_mtu_probe

        # calculate header size
        if packet_type != QuicPacketType.ONE_RTT:
            header_size = 11 + len(self._peer_cid) + len(self._host_cid)
            if packet_type == QuicPacketType.INITIAL:
                token_length = len(self._peer_token)
                header_size += size_uint_var(token_length) + token_length
        else:
            header_size = 3 + len(self._peer_cid)

        # check we have enough space
        if packet_start + header_size >= self._buffer_capacity:
            raise QuicPacketBuilderStop

        # determine ack epoch
        if packet_type == QuicPacketType.INITIAL:
            epoch = Epoch.INITIAL
        elif packet_type == QuicPacketType.HANDSHAKE:
            epoch = Epoch.HANDSHAKE
        else:
            epoch = Epoch.ONE_RTT

        packet_overhead = packet_start + header_size + crypto.aead_tag_size
        self._header_size = header_size
        self._packet = QuicSentPacket(
            epoch=epoch,
            in_flight=False,
            is_ack_eliciting=False,
            is_crypto_packet=False,
            is_mtu_probe=self._is_mtu_probe,
            packet_number=self._packet_number,
            packet_type=packet_type,
        )
        self._packet_buffer_space = self._buffer_capacity - packet_overhead
        self._packet_crypto = crypto
        self._packet_flight_space = self._flight_capacity - packet_overhead
        self._packet_payload = BufferWriter()
        self._packet_type = packet_type
        self.quic_logger_frames = self._packet.quic_logger_frames

    def _end_packet(self) -> None:
        """
        Ends the current packet.
        """
        payload = self._packet_payload
        if payload:
            packet_size = self._header_size + len(payload)

            # padding to ensure sufficient sample size
            padding_size = (
                PACKET_NUMBER_MAX_SIZE
                - PACKET_NUMBER_SEND_SIZE
                + self._header_size
                - packet_size
            )

            # Padding for datagrams containing initial packets; see RFC 9000
            # section 14.1.
            if (
                self._is_client or self._packet.is_ack_eliciting
            ) and self._packet_type == QuicPacketType.INITIAL:
                self._datagram_needs_padding = True

            # For datagrams containing 1-RTT data, we *must* apply the padding
            # inside the packet, we cannot tack bytes onto the end of the
            # datagram.
            if (
                self._datagram_needs_padding
                and self._packet_type == QuicPacketType.ONE_RTT
            ):
                if self.remaining_flight_space > padding_size:
                    padding_size = self.remaining_flight_space
                self._datagram_needs_padding = False

            # write padding
            if padding_size > 0:
                payload.push_bytes(bytes(padding_size))
                packet_size += padding_size
                self._packet.in_flight = True

                # log frame
                if self._quic_logger is not None:
                    self._packet.quic_logger_frames.append(
                        self._quic_logger.encode_padding_frame(length=padding_size)
                    )

            # The frames may have outgrown the capacity they asked for.
            if self.remaining_buffer_space < 0:
                raise BufferWriteError("Write out of bounds")

            # write header
            header = BufferWriter()
            if self._packet_type != QuicPacketType.ONE_RTT:
                length = (
                    packet_size
                    - self._header_size
                    + PACKET_NUMBER_SEND_SIZE
                    + self._packet_crypto.aead_tag_size
                )

                header.push_uint8(
                    encode_long_header_first_byte(
                        self._version, self._packet_type, PACKET_NUMBER_SEND_SIZE - 1
                    )
                )
                header.push_uint32(self._version)
                header.push_uint8(len(self._peer_cid))
                header.push_bytes(self._peer_cid)
                header.push_uint8(len(self._host_cid))
                header.push_bytes(self._host_cid)
                if self._packet_type == QuicPacketType.INITIAL:
                    header.push_uint_var(len(self._peer_token))
                    header.push_bytes(self._peer_token)
                header.push_uint16(length | 0x4000)
                header.push_uint16(self._packet_number & 0xFFFF)
            else:
                header.push_uint8(
                    PACKET_FIXED_BIT
                    | (self._spin_bit << 5)
                    | (self._packet_crypto.key_phase << 2)
                    | (PACKET_NUMBER_SEND_SIZE - 1)
                )
                header.push_bytes(self._peer_cid)
                header.push_uint16(self._packet_number & 0xFFFF)

            # encrypt
            data = self._packet_crypto.encrypt_packet(
                bytes(header), bytes(payload), self._packet_number
            )
            self._datagram += data
            self._packet.sent_bytes = len(data)
            self._packets.append(self._packet)
            if self._packet.in_flight:
                self._datagram_flight_bytes += self._packet.sent_bytes

            # Short header packets cannot be coalesced, we need a new datagram.
            if self._packet_type == QuicPacketType.ONE_RTT:
                self._flush_current_datagram()

            self._packet_number += 1

        self._packet = None
        self.quic_logger_frames = None

    def _flush_current_datagram(self) -> None:
        datagram_bytes = len(self._datagram)
        if datagram_bytes:
            # Padding for datagrams containing initial packets or path validation
            # frames; see RFC 9000 sections 8.2 and 14.1.
            if self._datagram_needs_padding:
                # These bytes follow the last packet, so they are not PADDING
                # frames and are neither in flight nor congestion controlled
                # (RFC 9002 section 2), but still count for anti-amplification.
                extra_bytes = self._buffer_capacity - datagram_bytes
                if extra_bytes > 0:
                    self._datagram += bytes(extra_bytes)
                    datagram_bytes += extra_bytes

            self._datagrams.append(self._datagram)
            self._flight_bytes += self._datagram_flight_bytes
            self._total_bytes += datagram_bytes
            self._datagram_init = True
            self._datagram = b""
