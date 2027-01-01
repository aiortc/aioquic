import contextlib
import io
import math
import os
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import FrozenInstanceError, replace
from typing import Any
from unittest import skipIf
from unittest.mock import patch

from aioquic import tls
from aioquic.buffer import UINT_VAR_MAX, Buffer, BufferWriter, encode_uint_var
from aioquic.quic import events
from aioquic.quic.configuration import SMALLEST_MAX_DATAGRAM_SIZE, QuicConfiguration
from aioquic.quic.connection import (
    MAX_LOCAL_CHALLENGES,
    MAX_NETWORK_PATHS,
    MAX_PENDING_CRYPTO,
    MAX_REMOTE_CHALLENGES,
    STREAM_COUNT_MAX,
    NetworkAddress,
    QuicConnection,
    QuicConnectionError,
    QuicConnectionId,
    QuicConnectionState,
    QuicConnectionStatistics,
    QuicNetworkPath,
    QuicReceiveContext,
    dump_cid,
    get_transport_parameters,
    stream_is_client_initiated,
    stream_is_unidirectional,
    truncate_reason_phrase,
)
from aioquic.quic.crypto import CryptoPair
from aioquic.quic.exceptions import (
    ConnectionConfigurationError,
    ConnectionStateError,
    DatagramFrameCapacityError,
    OutOfRangeError,
    StreamStateError,
    StreamTypeError,
)
from aioquic.quic.logger import QuicLogger
from aioquic.quic.packet import (
    QuicErrorCode,
    QuicFrameType,
    QuicPacketType,
    QuicPreferredAddress,
    QuicProtocolVersion,
    QuicTransportParameters,
    QuicVersionInformation,
    encode_quic_retry,
    encode_quic_version_negotiation,
    get_spin_bit,
    pretty_protocol_version,
    pull_quic_header,
    pull_quic_transport_parameters,
    push_quic_transport_parameters,
)
from aioquic.quic.packet_builder import QuicDeliveryState, QuicPacketBuilder
from aioquic.quic.recovery import K_GRANULARITY, QuicPacketPacer
from cryptography.hazmat.backends import default_backend

from .utils import (
    SERVER_CACERTFILE,
    SERVER_CERTFILE,
    SERVER_CERTFILE_WITH_CHAIN,
    SERVER_KEYFILE,
    SKIP_TESTS,
    TestCase,
    load_cert_chain,
    send_first_key_share_only,
)

CLIENT_ADDR = ("1.2.3.4", 1234)
NEW_CLIENT_ADDR = ("1.2.3.4", 2345)
CLIENT_HANDSHAKE_DATAGRAM_SIZES = [1200]

SERVER_ADDR = ("2.3.4.5", 4433)
SERVER_PREFERRED_ADDR = ("3.4.5.6", 4433)
SERVER_PREFERRED_ADDRESS = QuicPreferredAddress(
    ipv4_address=SERVER_PREFERRED_ADDR,
    ipv6_address=None,
    connection_id=bytes(8),
    stateless_reset_token=bytes(16),
)
SPOOFED_ADDR = ("6.7.8.9", 1234)
SERVER_INITIAL_DATAGRAM_SIZES = [1200, 1129]

HANDSHAKE_COMPLETED_EVENTS = [
    events.HandshakeCompleted,
    events.ConnectionIdIssued,
    events.ConnectionIdIssued,
    events.ConnectionIdIssued,
    events.ConnectionIdIssued,
    events.ConnectionIdIssued,
    events.ConnectionIdIssued,
    events.ConnectionIdIssued,
]
TICK = 0.05  # seconds


class SessionTicketStore:
    def __init__(self) -> None:
        self.tickets: dict[bytes, tls.SessionTicket] = {}

    def add(self, ticket: tls.SessionTicket) -> None:
        self.tickets[ticket.ticket] = ticket

    def pop(self, label: bytes) -> tls.SessionTicket | None:
        return self.tickets.pop(label, None)


def advertise_preferred_address(server: QuicConnection) -> None:
    """
    Make `server` advertise SERVER_PREFERRED_ADDR as its preferred address.
    """
    connection_id = QuicConnectionId(
        cid=os.urandom(8),
        sequence_number=1,
        stateless_reset_token=os.urandom(16),
        was_sent=True,
    )
    server._host_cids.append(connection_id)
    server._host_cid_seq = 2

    serialize_transport_parameters = server._serialize_transport_parameters

    def patched_serialize_transport_parameters() -> bytes:
        parameters = pull_quic_transport_parameters(
            Buffer(data=serialize_transport_parameters())
        )
        parameters.preferred_address = QuicPreferredAddress(
            ipv4_address=SERVER_PREFERRED_ADDR,
            ipv6_address=None,
            connection_id=connection_id.cid,
            stateless_reset_token=connection_id.stateless_reset_token,
        )
        return encode_transport_parameters(parameters)

    server._serialize_transport_parameters = (  # type: ignore[method-assign]
        patched_serialize_transport_parameters
    )


def client_receive_context(
    client: QuicConnection, epoch: tls.Epoch = tls.Epoch.ONE_RTT
) -> QuicReceiveContext:
    return QuicReceiveContext(
        epoch=epoch,
        host_cid=client.host_cid,
        network_path=client._network_paths[0],
        quic_logger_frames=[],
        time=time.time(),
        version=None,
    )


def consume_events(connection: QuicConnection) -> None:
    while True:
        event = connection.next_event()
        if event is None:
            break


def create_standalone_client(self: TestCase, **client_options: Any) -> QuicConnection:
    client = QuicConnection(
        configuration=QuicConfiguration(
            is_client=True, quic_logger=QuicLogger(), **client_options
        )
    )
    client._ack_delay = 0
    disable_x25519mlkem768(client)

    # kick-off handshake
    client.connect(SERVER_ADDR, now=time.time())
    self.assertEqual(drop(client), 1)

    return client


def create_standalone_server(
    self: TestCase, original_destination_connection_id: bytes = bytes(8)
) -> QuicConnection:
    server_configuration = QuicConfiguration(is_client=False, quic_logger=QuicLogger())
    load_cert_chain(server_configuration, SERVER_CERTFILE, SERVER_KEYFILE)

    server = QuicConnection(
        configuration=server_configuration,
        original_destination_connection_id=original_destination_connection_id,
    )
    server._ack_delay = 0

    return server


def crypto_datagram(
    *,
    data: bytes,
    host_cid: bytes = bytes([1] * 8),
    is_client: bool,
    offset: int = 0,
    original_destination_connection_id: bytes = bytes(8),
    packet_number: int = 0,
    peer_cid: bytes = bytes(8),
) -> bytes:
    """
    Return a datagram with a CRYPTO frame in an Initial packet.
    """
    crypto = CryptoPair()
    crypto.setup_initial(
        original_destination_connection_id,
        is_client=is_client,
        version=QuicProtocolVersion.VERSION_1,
    )
    builder = QuicPacketBuilder(
        host_cid=host_cid,
        is_client=is_client,
        max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
        packet_number=packet_number,
        peer_cid=peer_cid,
        version=QuicProtocolVersion.VERSION_1,
    )
    builder.start_packet(QuicPacketType.INITIAL, crypto)
    buf = builder.start_frame(QuicFrameType.CRYPTO)
    buf.push_uint_var(offset)
    buf.push_uint_var(len(data))
    buf.push_bytes(data)
    (datagram,) = builder.flush()[0]
    return datagram


def datagram_sizes(items: list[tuple[bytes, NetworkAddress]]) -> list[int]:
    return [len(x[0]) for x in items]


def new_connection_id(
    *,
    sequence_number: int,
    retire_prior_to: int = 0,
    connection_id: bytes = bytes(8),
) -> Buffer:
    buf = BufferWriter()
    buf.push_uint_var(sequence_number)
    buf.push_uint_var(retire_prior_to)
    buf.push_uint_var(len(connection_id))
    buf.push_bytes(connection_id)
    buf.push_bytes(bytes(16))  # stateless reset token
    return Buffer(data=bytes(buf))


def only_support_secp256r1(connection: QuicConnection) -> None:
    """
    Patch a connection's TLS initialization to only support SECP256R1.
    """
    real_initialize = connection._initialize

    def patched_initialize(peer_cid: bytes) -> None:
        real_initialize(peer_cid)
        connection.tls._supported_groups = [tls.Group.SECP256R1]

    connection._initialize = patched_initialize  # type: ignore[method-assign]


@contextlib.contextmanager
def client_and_server(
    client_kwargs: dict[str, Any] = {},
    client_options: dict[str, Any] = {},
    client_patch: Callable[[QuicConnection], None] = lambda x: None,
    handshake: bool = True,
    server_kwargs: dict[str, Any] = {},
    server_certfile: str = SERVER_CERTFILE,
    server_keyfile: str = SERVER_KEYFILE,
    server_options: dict[str, Any] = {},
    server_patch: Callable[[QuicConnection], None] = lambda x: None,
) -> Iterator[tuple[QuicConnection, QuicConnection]]:
    client_configuration = QuicConfiguration(
        is_client=True, quic_logger=QuicLogger(), **client_options
    )
    client_configuration.load_verify_locations(cafile=SERVER_CACERTFILE)

    client = QuicConnection(configuration=client_configuration, **client_kwargs)
    client._ack_delay = 0
    disable_packet_pacing(client)
    disable_x25519mlkem768(client)
    client_patch(client)

    server_configuration = QuicConfiguration(
        is_client=False, quic_logger=QuicLogger(), **server_options
    )
    load_cert_chain(server_configuration, server_certfile, server_keyfile)

    server = QuicConnection(
        configuration=server_configuration,
        original_destination_connection_id=client.original_destination_connection_id,
        **server_kwargs,
    )
    server._ack_delay = 0
    disable_packet_pacing(server)
    server_patch(server)

    # perform handshake
    if handshake:
        client.connect(SERVER_ADDR, now=time.time())
        for i in range(3):
            roundtrip(client, server)

    yield client, server

    # close
    client.close()
    server.close()


def disable_packet_pacing(connection: QuicConnection) -> None:
    class DummyPacketPacer(QuicPacketPacer):
        def __init__(self) -> None:
            super().__init__(max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE)

        def next_send_time(self, now: float) -> float | None:
            return None

    connection._loss._pacer = DummyPacketPacer()


def disable_x25519mlkem768(connection: QuicConnection) -> None:
    """
    Patch a connection's TLS initialization to leave out X25519MLKEM768, as
    without ML-KEM support, so that the client's ClientHello fits in one INITIAL
    packet whether or not ML-KEM is supported.
    """
    real_initialize = connection._initialize

    def patched_initialize(peer_cid: bytes) -> None:
        real_initialize(peer_cid)
        connection.tls._supported_groups = [
            group
            for group in connection.tls._supported_groups
            if group != tls.Group.X25519MLKEM768
        ]

    connection._initialize = patched_initialize  # type: ignore[method-assign]


def encode_transport_parameters(parameters: QuicTransportParameters) -> bytes:
    buf = BufferWriter()
    push_quic_transport_parameters(buf, parameters)
    return bytes(buf)


def sequence_numbers(connection_ids: Iterable[QuicConnectionId]) -> list[int]:
    return list(map(lambda x: x.sequence_number, connection_ids))


def stateless_reset(
    connection_id: QuicConnectionId, header: bytes = b"\x40" + bytes(8)
) -> bytes:
    """
    Return a Stateless Reset for a connection ID issued by the sender.
    """
    return header + os.urandom(16) + connection_id.stateless_reset_token


def transport_parameters_extensions(
    parameters: QuicTransportParameters,
) -> list[tls.Extension]:
    return [
        (
            tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS,
            encode_transport_parameters(parameters),
        )
    ]


def drop(sender: QuicConnection) -> int:
    """
    Drop datagrams from `sender`.
    """
    return len(sender.datagrams_to_send(now=time.time()))


def receive_from(
    sender: QuicConnection, receiver: QuicConnection, from_addr: NetworkAddress
) -> list[NetworkAddress]:
    """
    Send datagrams from `sender` to `receiver`, as if they came from `from_addr`.

    Returns the destination addresses of the datagrams.
    """
    addrs = []
    for data, addr in sender.datagrams_to_send(now=time.time()):
        addrs.append(addr)
        receiver.receive_datagram(data, from_addr, now=time.time())
    return addrs


def roundtrip(sender: QuicConnection, receiver: QuicConnection) -> tuple[int, int]:
    """
    Send datagrams from `sender` to `receiver` and back.
    """
    return (transfer(sender, receiver), transfer(receiver, sender))


def roundtrip_until_done(sender: QuicConnection, receiver: QuicConnection) -> None:
    """
    Send datagrams from `sender` to `receiver` and back
    repeatedly until no more datagrams are exchanged.
    """
    rounds = 0
    while roundtrip(sender, receiver) != (0, 0):
        rounds += 1
        assert rounds < 10, "Too many roundtrips!"


def transfer(sender: QuicConnection, receiver: QuicConnection) -> int:
    """
    Send datagrams from `sender` to `receiver`.
    """
    datagrams = 0
    from_addr = CLIENT_ADDR if sender._is_client else SERVER_ADDR
    for data, addr in sender.datagrams_to_send(now=time.time()):
        datagrams += 1
        receiver.receive_datagram(data, from_addr, now=time.time())
    return datagrams


class QuicConnectionTestCase(TestCase):
    def assertEvents(
        self, connection: QuicConnection, expected: list[type[events.QuicEvent]]
    ) -> None:
        types = []
        while True:
            event = connection.next_event()
            if event is not None:
                types.append(type(event))
            else:
                break
        self.assertEqual(types, expected)

    def assertEventsEqual(
        self, connection: QuicConnection, expected: list[events.QuicEvent]
    ) -> None:
        """
        Check the connection's pending events, comparing their values.
        """
        self.assertEqual(list(iter(connection.next_event, None)), expected)

    @contextlib.contextmanager
    def assertPacketsDropped(
        self, connection: QuicConnection, triggers: list[str]
    ) -> Iterator[None]:
        """
        Check the packets `connection` drops while the block runs.

        `triggers` lists the reason ("trigger") of every `quic:packet_dropped`
        event that `connection` logs inside the block, in order. Packets dropped
        before the block, for instance during the handshake, are ignored. An empty
        list checks that no packet is dropped.
        """

        def dropped() -> list[str]:
            log = connection.configuration.quic_logger.to_dict()
            return [
                event["data"]["trigger"]
                for event in log["traces"][0]["events"]
                if event["name"] == "quic:packet_dropped"
            ]

        before = len(dropped())
        yield
        self.assertEqual(dropped()[before:], triggers)

    def assertSentPackets(
        self, connection: QuicConnection, expected: list[int]
    ) -> None:
        counts = [len(space.sent_packets) for space in connection._loss.spaces]
        self.assertEqual(counts, expected)

    def create_session_ticket(
        self,
        client_options: dict[str, Any] = {},
        server_options: dict[str, Any] = {},
    ) -> tuple[tls.SessionTicket, SessionTicketStore]:
        """
        Perform a handshake and return the client's session ticket, along with
        the server's ticket store.
        """
        client_tickets: list[tls.SessionTicket] = []
        ticket_store = SessionTicketStore()
        with client_and_server(
            client_kwargs={"session_ticket_handler": client_tickets.append},
            client_options=client_options,
            server_kwargs={"session_ticket_handler": ticket_store.add},
            server_options=server_options,
        ):
            pass
        return client_tickets[0], ticket_store


class QuicConnectionTimelineTest(QuicConnectionTestCase):
    """
    Step connections through simulated time one network hop at a time, checking
    datagrams, timers and sent packets after each step.
    """

    def acked_ranges(self, connection: QuicConnection) -> list[list[list[int]]]:
        """
        Return the ranges of the ACK frames sent by `connection`.
        """
        log = connection.configuration.quic_logger.to_dict()
        return [
            frame["acked_ranges"]
            for event in log["traces"][0]["events"]
            if event["name"] == "quic:packet_sent"
            for frame in event["data"]["frames"]
            if frame["frame_type"] == "ack"
        ]

    def advance_by_tick(self, now: float) -> float:
        """
        Move time forward by one network hop, checking no timer is skipped.
        """
        now += TICK
        self.assertNoTimerDueBefore(now)
        return now

    def advance_to_timer(self, now: float, connection: QuicConnection) -> float:
        """
        Move time forward to the connection's timer, checking it is not in the
        past and that no other timer is due before it.
        """
        timer = connection.get_timer()
        self.assertIsNotNone(timer)
        self.assertGreaterEqual(timer, now)
        self.assertNoTimerDueBefore(timer)
        return timer

    def assertNoTimerDueBefore(self, when: float) -> None:
        for connection in self._watched_connections:
            timer = connection.get_timer()
            if timer is not None:
                role = "client" if connection._is_client else "server"
                self.assertGreaterEqual(timer, when, f"The {role}'s timer is overdue.")

    def discover_path_mtu(
        self, sender: QuicConnection, receiver: QuicConnection, now: float
    ) -> float:
        """
        Let `sender` discover the path MTU with a single probe and return the time
        at which it receives the acknowledgment.
        """
        sender_addr, receiver_addr = CLIENT_ADDR, SERVER_ADDR
        if not sender._is_client:
            sender_addr, receiver_addr = SERVER_ADDR, CLIENT_ADDR

        sender.enable_path_mtu_discovery()
        items = sender.datagrams_to_send(now=now)
        self.assertEqual(
            [(len(data), addr) for data, addr in items], [(1452, receiver_addr)]
        )
        now = self.advance_by_tick(now)
        receiver.receive_datagram(items[0][0], sender_addr, now=now)
        items = receiver.datagrams_to_send(now=now)
        now = self.advance_by_tick(now)
        sender.receive_datagram(items[0][0], receiver_addr, now=now)
        self.assertEqual(sender.datagrams_to_send(now=now), [])
        return now

    def handshake(
        self, client: QuicConnection, server: QuicConnection, now: float
    ) -> float:
        """
        Perform the handshake without loss and return the time it completes.
        """
        client.connect(SERVER_ADDR, now=now)
        sender, receiver = client, server
        idle_turns = 0
        while idle_turns < 2:
            items = sender.datagrams_to_send(now=now)
            idle_turns = 0 if items else idle_turns + 1
            now = self.advance_by_tick(now)
            from_addr = CLIENT_ADDR if sender is client else SERVER_ADDR
            for data, addr in items:
                receiver.receive_datagram(data, from_addr, now=now)
            sender, receiver = receiver, sender
        consume_events(client)
        consume_events(server)
        return now

    def path_challenges(self, connection: QuicConnection) -> list[str]:
        """
        Return the data of the PATH_CHALLENGE frames sent by `connection`.
        """
        log = connection.configuration.quic_logger.to_dict()
        return [
            frame["data"]
            for event in log["traces"][0]["events"]
            if event["name"] == "quic:packet_sent"
            for frame in event["data"]["frames"]
            if frame["frame_type"] == "path_challenge"
        ]

    def probing_datagram(
        self,
        client: QuicConnection,
        connection_id: QuicConnectionId,
        frame_type: int,
        data: bytes,
        max_total_bytes: int | None = None,
    ) -> bytes:
        """
        Build a datagram with which the client probes a new path, using a
        connection ID reserved for that path, as a client which supports
        migration would.
        """
        builder = QuicPacketBuilder(
            host_cid=client.host_cid,
            is_client=True,
            max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
            packet_number=client._packet_number,
            peer_cid=connection_id.cid,
            version=client._version,
        )
        builder.max_total_bytes = max_total_bytes
        builder.start_packet(QuicPacketType.ONE_RTT, client._cryptos[tls.Epoch.ONE_RTT])
        buf = builder.start_frame(frame_type, capacity=9)
        buf.push_bytes(data)
        datagrams, packets = builder.flush()
        client._packet_number = builder.packet_number
        space = client._spaces[tls.Epoch.ONE_RTT]
        space.largest_sent_packet = packets[-1].packet_number
        return datagrams[0]

    def test_ack_delay_exponent(self) -> None:
        """
        Check the client decodes the ACK Delay field with the exponent the server
        advertised, and deducts the delay from its RTT sample (RFC 9000 section
        19.3, RFC 9002 section 5.3).
        """

        def patch(server: QuicConnection) -> None:
            server._local_ack_delay_exponent = 10

        with client_and_server(handshake=False, server_patch=patch) as (
            client,
            server,
        ):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.assertAlmostEqual(client._loss._rtt_smoothed, 0.1)

            # Server delays its ACKs by 25 ms. Client sends stream data.
            server._ack_delay = 0.025
            client.send_stream_data(0, b"ping")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [35])
            self.assertAlmostEqual(client.get_timer(), 0.625)
            self.assertSentPackets(client, [0, 0, 2])
            self.assertEvents(client, [])

            # Server receives stream data, arms its ACK timer.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(server.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 0])
            self.assertEvents(server, [events.StreamDataReceived])

            # Server's ACK timer fires, it sends an ACK with a delay of 25 ms,
            # encoded as 24 units of 1024 microseconds.
            now = self.advance_to_timer(now, server)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.4)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [])

            # Client receives the ACK. The 125 ms RTT sample less the 24.576 ms
            # ACK delay gives 100.424 ms.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 60.475)  # idle timeout
            self.assertSentPackets(client, [0, 0, 0])
            self.assertEvents(client, [])
            self.assertAlmostEqual(client._loss._rtt_latest, 0.125)
            self.assertAlmostEqual(client._loss._rtt_smoothed, 0.100053)

    def test_connect_with_0rtt_and_amplification_limited_paced_response(self) -> None:
        """
        Check a server whose anti-amplification limit leaves no room even for an
        INITIAL packet does not keep its pacing timer.

        The client receives the INITIAL but not the HANDSHAKE packet which
        follows it, so its ACK gives the server an RTT sample, which starts
        pacing (RFC 9002 section 7.7), without validating the client's address.
        Pacing then holds back the 0.5-RTT data as the server uses up the limit.
        """
        client_ticket, ticket_store = self.create_session_ticket()

        def patch(server: QuicConnection) -> None:
            server._ack_delay = K_GRANULARITY
            server._loss._pacer = QuicPacketPacer(
                max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE
            )

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_patch=patch,
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL + 0-RTT request.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"GET /", end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 1])
            self.assertEvents(client, [])

            # Server receives INITIAL + 0-RTT request, sends INITIAL + HANDSHAKE
            # and 0.5-RTT data until the anti-amplification limit.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.send_stream_data(stream_id, bytes(100000), end_stream=True)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200, 1200])
            self.assertAlmostEqual(server.get_timer(), 10.05)
            self.assertSentPackets(server, [1, 1, 3])
            self.assertEvents(
                server, [events.ProtocolNegotiated, events.StreamDataReceived]
            )

            # Client receives the INITIAL but not the HANDSHAKE packet which
            # follows it, sends an ACK.
            now = self.advance_by_tick(now)
            data = items[0][0]
            header = pull_quic_header(Buffer(data=data), host_cid_length=8)
            self.assertEqual(header.packet_type, QuicPacketType.INITIAL)
            client.receive_datagram(data[: header.packet_length], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [1, 0, 1])
            self.assertEvents(client, [])

            # Server receives the ACK, sends the pending ACK and 0.5-RTT data until
            # pacing holds it back, having used up the anti-amplification limit.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200, 1200])
            self.assertAlmostEqual(server.get_timer(), 0.15987736)
            self.assertSentPackets(server, [0, 1, 6])
            self.assertEvents(server, [])
            self.assertEqual(self.acked_ranges(server), [[[0, 0]], [[1, 1]]])

            # Server's pacing timer fires, but there is no room even for an INITIAL
            # packet, so only the handshake timer is armed.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertAlmostEqual(server.get_timer(), 10.05)
            self.assertSentPackets(server, [0, 1, 6])
            self.assertEvents(server, [])

    def test_connect_with_0rtt_and_amplification_limited_response(self) -> None:
        """
        Check a server whose anti-amplification limit leaves no room for an ACK
        or a probe does not arm its ACK timer or its PTO until it receives a
        datagram (RFC 9000 section 8.1 and RFC 9002 section 6.2.2.1).

        The server answers a 0-RTT request with 0.5-RTT data until it has sent
        three times the data it received, before its ACK delay expires. The ACK
        remains pending, and is sent once a datagram raises the limit, even
        though its packets are discarded (RFC 9002 appendix A.6).
        """
        client_ticket, ticket_store = self.create_session_ticket()

        def patch(server: QuicConnection) -> None:
            server._ack_delay = K_GRANULARITY

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_patch=patch,
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL + 0-RTT request.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"GET /", end_stream=True)
            client_items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(client_items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 1])
            self.assertEvents(client, [])

            # Server receives INITIAL + 0-RTT request, sends INITIAL + HANDSHAKE
            # and 0.5-RTT data until the anti-amplification limit, which leaves no
            # room for the ACK or a probe, so only the handshake timeout remains.
            now = self.advance_by_tick(now)
            server.receive_datagram(client_items[0][0], CLIENT_ADDR, now=now)
            server.send_stream_data(stream_id, bytes(100000), end_stream=True)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200, 1200])
            self.assertAlmostEqual(server.get_timer(), 10.05)
            self.assertSentPackets(server, [1, 1, 3])
            self.assertEvents(
                server, [events.ProtocolNegotiated, events.StreamDataReceived]
            )
            self.assertEqual(self.acked_ranges(server), [[[0, 0]]])

            # Server receives a duplicate of the client's datagram, whose packets
            # it discards, but which raises its anti-amplification limit, so it
            # sends the pending ACK and more 0.5-RTT data up to the limit again.
            now = self.advance_by_tick(now)
            server.receive_datagram(client_items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200, 1200])
            self.assertAlmostEqual(server.get_timer(), 10.05)
            self.assertSentPackets(server, [1, 1, 6])
            self.assertEvents(server, [])
            self.assertEqual(self.acked_ranges(server), [[[0, 0]], [[1, 1]]])

    def test_connect_with_0rtt_and_late_0rtt_packet(self) -> None:
        """
        Check clients discard 0-RTT keys once they install 1-RTT keys, and servers
        once they receive a 1-RTT packet (RFC 9001 section 4.9.3).

        A 0-RTT packet which arrives after that is dropped, and the client resends
        its data in a 1-RTT packet once it detects the loss.
        """
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL + 0-RTT data.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"hello", end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 1])
            self.assertEvents(client, [])

            # Client sends more 0-RTT data, which is delayed.
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"world", end_stream=True)
            late_items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(late_items), [52])
            header = pull_quic_header(Buffer(data=late_items[0][0]), host_cid_length=8)
            self.assertEqual(header.packet_type, QuicPacketType.ZERO_RTT)
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 2])
            self.assertEvents(client, [])

            # Server receives INITIAL + 0-RTT data, sends INITIAL + HANDSHAKE and
            # an ACK for the 0-RTT data.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 1, 1])
            self.assertEvents(
                server, [events.ProtocolNegotiated, events.StreamDataReceived]
            )
            self.assertTrue(server._cryptos[tls.Epoch.ZERO_RTT].recv.is_valid())

            # Client receives INITIAL + HANDSHAKE and the ACK, installs 1-RTT keys
            # and discards its 0-RTT keys, sends FINISHED and 1-RTT data.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.35)
            self.assertSentPackets(client, [0, 1, 2])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )
            self.assertFalse(client._cryptos[tls.Epoch.ZERO_RTT].send.is_valid())

            # Server receives FINISHED and 1-RTT data, discards its 0-RTT keys,
            # sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [231])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)
            self.assertFalse(server._cryptos[tls.Epoch.ZERO_RTT].recv.is_valid())

            # Server then receives the delayed 0-RTT data, which it drops.
            with self.assertPacketsDropped(server, ["key_unavailable"]):
                server.receive_datagram(late_items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(datagram_sizes(server.datagrams_to_send(now=now)), [])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEvents(server, [])

            # Client receives HANDSHAKE_DONE, detects the loss of the delayed 0-RTT
            # data and resends it in 1-RTT.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [41])
            self.assertAlmostEqual(client.get_timer(), 0.4375)
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

            # Server receives the 1-RTT data, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.25)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [events.StreamDataReceived])

    def test_connect_with_0rtt_and_lost_client_first_flight(self) -> None:
        """
        Check the client pads datagrams carrying INITIAL packets to 1200 bytes
        when its congestion window is nearly full (RFC 9000 section 14.1).

        The client's first flight of INITIAL and 0-RTT data is lost, so when the
        server acknowledges the retransmitted INITIALs, the congestion window has
        room for less than a full datagram. The padding after the INITIAL and
        HANDSHAKE packets is not in flight, but 1-RTT data would have to be padded
        with PADDING frames, so it is sent in a datagram of its own. The server
        delays its ACK of the 0-RTT data, which would make the client detect the
        loss of its first flight and free the congestion window.
        """
        client_ticket, ticket_store = self.create_session_ticket()

        def patch(server: QuicConnection) -> None:
            server._ack_delay = K_GRANULARITY

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_patch=patch,
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL and 0-RTT data, which fill the congestion window.
            # The amount of data leaves the client's congestion window with room
            # for less than a full datagram once its probes are acknowledged.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, bytes(11720), end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200] * 10)
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 10])
            self.assertEvents(client, [])
            self.assertEqual(client._loss.bytes_in_flight, 12000)
            self.assertEqual(client._loss.congestion_window, 12000)

            # The first flight is lost, client's PTO fires and it retransmits
            # INITIAL with the rest of the 0-RTT data, then INITIAL again.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 0.6)
            self.assertSentPackets(client, [1, 0, 11])
            self.assertEvents(client, [])

            # Server receives both INITIALs and 0-RTT data, sends INITIAL +
            # HANDSHAKE.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(server.get_timer(), 0.251)
            self.assertSentPackets(server, [1, 1, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Server's ACK timer fires, it sends an ACK for the 0-RTT data, which
            # arrives after INITIAL + HANDSHAKE.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            ack_items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(ack_items), [33])
            self.assertAlmostEqual(server.get_timer(), 0.45)
            self.assertSentPackets(server, [1, 1, 1])
            self.assertEvents(server, [])

            # Client receives INITIAL + HANDSHAKE, sends a padded datagram with
            # INITIAL + HANDSHAKE, and 1-RTT data in a datagram of its own.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(
                client._loss.congestion_window - client._loss.bytes_in_flight, 210
            )
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 55])
            self.assertAlmostEqual(client.get_timer(), 0.604)
            self.assertSentPackets(client, [0, 1, 12])
            self.assertEvents(
                client,
                [
                    events.ProtocolNegotiated,
                    events.HandshakeCompleted,
                    events.ConnectionIdIssued,
                ],
            )

    def test_connect_with_0rtt_and_retry(self) -> None:
        """
        Check the client answers a Retry by sending its 0-RTT data again in new
        packets (RFC 9000 section 17.2.5.3).
        """
        client_ticket, ticket_store = self.create_session_ticket()
        retry_source_cid = bytes.fromhex("85abb547bf28be97")

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={
                "retry_source_connection_id": retry_source_cid,
                "session_ticket_fetcher": ticket_store.pop,
            },
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL + 0-RTT data.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"hello", end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 1])
            self.assertEvents(client, [])

            # Server receives INITIAL + 0-RTT data, sends a Retry.
            now = self.advance_by_tick(now)
            retry = encode_quic_retry(
                version=client._version,
                source_cid=retry_source_cid,
                destination_cid=client.host_cid,
                original_destination_cid=client.original_destination_connection_id,
                retry_token=bytes(16),
            )

            # Client receives the Retry, sends INITIAL + 0-RTT data again.
            now = self.advance_by_tick(now)
            client.receive_datagram(retry, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [1, 0, 1])
            self.assertEvents(client, [])

            # Server receives INITIAL + 0-RTT data, sends INITIAL + HANDSHAKE and
            # an ACK for the 0-RTT data.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(server.get_timer(), 0.35)
            self.assertSentPackets(server, [1, 1, 1])
            self.assertEvents(
                server, [events.ProtocolNegotiated, events.StreamDataReceived]
            )

            # Client receives INITIAL + HANDSHAKE and the ACK, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.45)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [231])
            self.assertAlmostEqual(server.get_timer(), 0.525)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.3)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_0rtt_and_version_negotiation(self) -> None:
        """
        Check the client answers a Version Negotiation packet by sending its 0-RTT
        data again in 1-RTT packets, as a session ticket from QUIC version 1 cannot
        be used in version 2 (RFC 9368 section 2.1, RFC 9369 section 5).
        """
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options={"supported_versions": [QuicProtocolVersion.VERSION_2]},
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL + 0-RTT data in version 1.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"hello", end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 1])
            self.assertEqual(client._loss.bytes_in_flight, 519)
            self.assertEvents(client, [])

            # Server receives INITIAL + 0-RTT data, sends a Version Negotiation
            # packet.
            now = self.advance_by_tick(now)
            version_negotiation = encode_quic_version_negotiation(
                source_cid=client._peer_cid.cid,
                destination_cid=client.host_cid,
                supported_versions=[QuicProtocolVersion.VERSION_2],
            )

            # Client receives the Version Negotiation packet, sends INITIAL in
            # version 2 without the session ticket.
            now = self.advance_by_tick(now)
            client.receive_datagram(version_negotiation, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEqual(client._loss.bytes_in_flight, 330)
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1125])
            self.assertAlmostEqual(server.get_timer(), 0.35)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED + 1-RTT data.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.5)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )
            self.assertEqual(client._version, QuicProtocolVersion.VERSION_2)

            # Server receives FINISHED + 1-RTT data, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.525)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(
                server,
                [events.HandshakeCompleted, events.StreamDataReceived]
                + HANDSHAKE_COMPLETED_EVENTS[1:],
            )

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.3)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEqual(client._loss.bytes_in_flight, 0)
            self.assertEvents(client, [])

    def test_connect_with_0rtt_rejected(self) -> None:
        """
        Check the client sends its 0-RTT data again along with its FINISHED when the
        server rejects 0-RTT, and respects the server's limit, which is lower than
        the session ticket's (RFC 9001 section 4.6.2).

        The 0-RTT packets are no longer in flight (RFC 9002 section 6.4).
        """
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options={"max_stream_data": 1000},
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL + 0-RTT data.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, bytes(1500), end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 863])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 2])
            self.assertEqual(client._loss.bytes_in_flight, 2063)
            self.assertEvents(client, [])

            # Server receives INITIAL + 0-RTT data, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.receive_datagram(items[1][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 1, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED and the data the
            # server's limit allows.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 213])
            self.assertAlmostEqual(client.get_timer(), 0.4)
            self.assertSentPackets(client, [0, 1, 2])
            self.assertEqual(client._loss.bytes_in_flight, 1364)
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED and data, sends HANDSHAKE_DONE and raises its
            # limit.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.receive_datagram(items[1][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [233])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(
                server,
                [
                    events.HandshakeCompleted,
                    events.StreamDataReceived,
                    events.StreamDataReceived,
                ]
                + HANDSHAKE_COMPLETED_EVENTS[1:],
            )

            # Client receives HANDSHAKE_DONE and the raised limit, sends the rest of
            # the data.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [538])
            self.assertAlmostEqual(client.get_timer(), 0.475)
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

            # Server receives the rest of the data, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.25)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [events.StreamDataReceived])

    def test_connect_with_0rtt_without_loss(self) -> None:
        """
        Check the server acknowledges 0-RTT data in 1-RTT packets before the
        handshake completes (RFC 9000 sections 7 and 13.2.1).
        """
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL + 0-RTT data.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"hello", end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 1])
            self.assertEvents(client, [])

            # Server receives INITIAL + 0-RTT data, sends INITIAL + HANDSHAKE and
            # an ACK for the 0-RTT data.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 1, 1])
            self.assertEvents(
                server, [events.ProtocolNegotiated, events.StreamDataReceived]
            )

            # Client receives INITIAL + HANDSHAKE and the ACK, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.35)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [231])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.2)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_delayed_client_finished_and_session_ticket(self) -> None:
        """
        Check the server does not send a session ticket before the client's
        FINISHED is received, as 1-RTT packets cannot be acknowledged until then.
        """
        client_tickets: list[tls.SessionTicket] = []
        ticket_store = SessionTicketStore()

        with client_and_server(
            client_kwargs={"session_ticket_handler": client_tickets.append},
            handshake=False,
            server_kwargs={"session_ticket_handler": ticket_store.add},
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertSentPackets(server, [1, 2, 0])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED which is delayed.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            delayed_items = client.datagrams_to_send(now=now)

            # Server's PTO fires, it retransmits INITIAL + HANDSHAKE.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 71])

            # No session ticket has been issued or sent.
            self.assertEqual(ticket_store.tickets, {})
            self.assertFalse(
                any(
                    packet.is_crypto_packet
                    for packet in server._spaces[
                        tls.Epoch.ONE_RTT
                    ].sent_packets.values()
                )
            )

            # Server receives the delayed FINISHED, sends session ticket.
            now = self.advance_by_tick(now)
            for data, addr in delayed_items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            self.assertEqual(len(ticket_store.tickets), 1)
            items = server.datagrams_to_send(now=now)

            # Client receives session ticket.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            self.assertEqual(len(client_tickets), 1)
            self.assertEqual(
                client_tickets[0].ticket, list(ticket_store.tickets.keys())[0]
            )

    def test_connect_with_delayed_client_initial_and_ping_probe(self) -> None:
        """
        Check the handshake completes if the client's PTO probe contains a PING
        and arrives before the client's delayed INITIAL.

        The first packet sent by a client always contains a CRYPTO frame, and PING
        frames are allowed in INITIAL packets (RFC 9000 section 17.2.2).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL, which is delayed.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            delayed = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(delayed), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Client's PTO fires and it sends two probes. aioquic retransmits its
            # ClientHello, other clients send a PING: replace the probes with
            # INITIALs containing a PING.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 0.6)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])
            crypto = CryptoPair()
            crypto.setup_initial(
                client._peer_cid.cid, is_client=True, version=client._version
            )
            datagrams = []
            for packet_number in (1, 2):
                builder = QuicPacketBuilder(
                    host_cid=client.host_cid,
                    is_client=True,
                    max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
                    packet_number=packet_number,
                    peer_cid=client._peer_cid.cid,
                    version=client._version,
                )
                builder.start_packet(QuicPacketType.INITIAL, crypto)
                builder.start_frame(QuicFrameType.PING)
                datagrams += builder.flush()[0]
            self.assertEqual([len(data) for data in datagrams], [1200, 1200])

            # Server receives PINGs, sends ACK.
            now = self.advance_by_tick(now)
            for data in datagrams:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [49])
            self.assertEqual(self.acked_ranges(server), [[[1, 2]]])
            self.assertAlmostEqual(server.get_timer(), 10.25)  # handshake timeout
            self.assertSentPackets(server, [1, 0, 0])
            self.assertEvents(server, [])

            # Client receives ACK, sends nothing.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertAlmostEqual(client.get_timer(), 0.8)
            self.assertSentPackets(client, [0, 0, 0])
            self.assertEvents(client, [])

            # Server receives the delayed INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(delayed[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1130])
            self.assertEqual(self.acked_ranges(server), [[[1, 2]], [[0, 2]]])
            self.assertAlmostEqual(server.get_timer(), 0.55)
            self.assertSentPackets(server, [2, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.7)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.725)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.5)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_handshake_timeout(self) -> None:
        """
        Check the server terminates a connection whose handshake has not completed
        10 seconds after its first datagram, although the client's retransmissions
        restart its idle timer (RFC 9000 section 21.6).

        All the server's datagrams are lost.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE, which are lost.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertAlmostEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client's PTO fires, it retransmits INITIAL in two datagrams.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 0.6)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives both INITIALs, retransmits INITIAL + HANDSHAKE,
            # which are lost.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertAlmostEqual(server.get_timer(), 0.45)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [])

            # Server's PTO fires, it retransmits INITIAL + HANDSHAKE.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1124])
            self.assertAlmostEqual(server.get_timer(), 0.85)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [])

            # Client's PTO fires, it retransmits INITIAL in two datagrams.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 1.4)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives both INITIALs, sends ACK, which is lost.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [49])
            self.assertAlmostEqual(server.get_timer(), 0.85)
            self.assertSentPackets(server, [2, 2, 0])
            self.assertEvents(server, [])

            # Server's PTO fires, it retransmits INITIAL + HANDSHAKE.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1124])
            self.assertAlmostEqual(server.get_timer(), 1.65)
            self.assertSentPackets(server, [2, 2, 0])
            self.assertEvents(server, [])

            # Client's PTO fires, it retransmits INITIAL in two datagrams.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 3.0)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives both INITIALs, sends ACK, which is lost.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [49])
            self.assertAlmostEqual(server.get_timer(), 1.65)
            self.assertSentPackets(server, [3, 2, 0])
            self.assertEvents(server, [])

            # Server's PTO fires, it retransmits INITIAL + HANDSHAKE.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1124])
            self.assertAlmostEqual(server.get_timer(), 3.25)
            self.assertSentPackets(server, [3, 2, 0])
            self.assertEvents(server, [])

            # Client's PTO fires, it retransmits INITIAL in two datagrams.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 6.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives both INITIALs, sends ACK, which is lost.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [49])
            self.assertAlmostEqual(server.get_timer(), 3.25)
            self.assertSentPackets(server, [4, 2, 0])
            self.assertEvents(server, [])

            # Server's PTO fires, it retransmits INITIAL + HANDSHAKE.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1124])
            self.assertAlmostEqual(server.get_timer(), 6.45)
            self.assertSentPackets(server, [4, 2, 0])
            self.assertEvents(server, [])

            # Client's PTO fires, it retransmits INITIAL in two datagrams.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 12.6)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives both INITIALs, which restart its idle timer, sends
            # ACK, which is lost.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [49])
            self.assertAlmostEqual(server.get_timer(), 6.45)
            self.assertSentPackets(server, [5, 2, 0])
            self.assertEvents(server, [])

            # Server's PTO fires, it retransmits up to the anti-amplification
            # limit, so its PTO is not armed and only the handshake timeout remains.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1124])
            self.assertAlmostEqual(server.get_timer(), 10.05)
            self.assertSentPackets(server, [5, 2, 0])
            self.assertEvents(server, [])

            # Server's handshake timeout fires, it terminates the connection
            # without sending anything.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertIsNone(server.get_timer())
            self.assertSentPackets(server, [0, 0, 0])
            self.assertEvents(server, [events.ConnectionTerminated])
            self.assertEqual(server._close_event.reason_phrase, "Handshake timeout")

    def test_connect_with_late_server_handshake(self) -> None:
        """
        Check the client does not speed up handshake completion when a HANDSHAKE
        packet arrives after it discarded its handshake keys.

        Only a packet which arrives before the client obtains handshake keys
        suggests the server's INITIAL was lost (RFC 9002 section 6.2.3).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server_items = server.datagrams_to_send(now=now)
            self.assertEqual(
                datagram_sizes(server_items), SERVER_INITIAL_DATAGRAM_SIZES
            )
            self.assertAlmostEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(server_items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(server_items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.4)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, discards its handshake keys and
            # sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.2)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

            # Client receives a late copy of the server's second HANDSHAKE packet,
            # which it cannot decrypt, and sends nothing.
            now = self.advance_by_tick(now)
            client.receive_datagram(server_items[1][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 60.2)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_lost_client_initial(self) -> None:
        """
        Check the handshake completes if the client's INITIAL is lost.

        The client's PTO fires and it retransmits its INITIAL twice, in two
        datagrams (RFC 9002 section 6.2.4), so the handshake still proceeds when
        one of them is lost too.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # INITIAL is lost, client's PTO fires and it retransmits INITIAL in
            # two datagrams, the first of which is lost too.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 0.6)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[1][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertAlmostEqual(server.get_timer(), 0.45)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.6)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.625)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.4)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_lost_client_initial_and_retry(self) -> None:
        """
        Check a Retry received after a PTO resets the PTO count, without a
        congestion event (RFC 9002 section 6.3).
        """
        retry_source_cid = bytes.fromhex("85abb547bf28be97")
        with client_and_server(
            handshake=False,
            server_kwargs={"retry_source_connection_id": retry_source_cid},
        ) as (client, server):
            self.watch_timers(client, server)
            congestion_window = client._loss.congestion_window

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # INITIAL is lost, client's PTO fires and it retransmits INITIAL in
            # two datagrams.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 0.6)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends a Retry.
            now = self.advance_by_tick(now)
            retry = encode_quic_retry(
                version=client._version,
                source_cid=retry_source_cid,
                destination_cid=client.host_cid,
                original_destination_cid=client.original_destination_connection_id,
                retry_token=bytes(16),
            )

            # Client receives the Retry, sends INITIAL. Its PTO is no longer
            # backed off and its congestion window is unchanged.
            now = self.advance_by_tick(now)
            client.receive_datagram(retry, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.5)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEqual(client._loss.congestion_window, congestion_window)
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1139])
            self.assertAlmostEqual(server.get_timer(), 0.55)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.7)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.725)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.5)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_lost_client_stream_data(self) -> None:
        """
        Check the client's PTO probe retransmits stream data which is lost once
        the handshake is confirmed, rather than a bare PING whose ACK would only
        then reveal the loss (RFC 9002 section 6.2.4). This is not a congestion
        event.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertTrue(client._handshake_confirmed)
            ack_items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(ack_items), [32])
            self.assertSentPackets(client, [0, 0, 1])

            # Client sends stream data, which is lost.
            client.send_stream_data(0, b"GET /index.html\r\n", end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [48])
            self.assertAlmostEqual(client.get_timer(), 0.475)
            self.assertSentPackets(client, [0, 0, 2])

            # Server receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            server.receive_datagram(ack_items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(server.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(server.get_timer(), 60.25)  # idle timeout
            self.assertSentPackets(server, [0, 0, 0])

            # Client's PTO fires, it retransmits the stream data in two datagrams
            # without reducing its congestion window.
            congestion_window = client._loss.congestion_window
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [49, 49])
            self.assertAlmostEqual(client.get_timer(), 1.025)
            self.assertSentPackets(client, [0, 0, 2])
            self.assertEqual(client._loss.congestion_window, congestion_window)

            # Server receives stream data twice, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.receive_datagram(items[1][0], CLIENT_ADDR, now=now)
            self.assertEvents(server, [events.StreamDataReceived])
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [34])
            self.assertAlmostEqual(server.get_timer(), 60.525)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])

            # Client receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 60.575)  # idle timeout
            self.assertSentPackets(client, [0, 0, 0])

    def test_connect_with_lost_server_encrypted_extensions(self) -> None:
        """
        Check the client acknowledges the server's HANDSHAKE packets even if the
        one carrying EncryptedExtensions is lost, so that the server can detect
        the loss without waiting for its PTO.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])

            # Client receives the INITIAL but not the HANDSHAKE packet which
            # follows it, then receives the second HANDSHAKE packet.
            now = self.advance_by_tick(now)
            data = items[0][0]
            header = pull_quic_header(Buffer(data=data), host_cid_length=8)
            self.assertEqual(header.packet_type, QuicPacketType.INITIAL)
            client.receive_datagram(data[: header.packet_length], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            self.assertEqual(
                client.tls.state, tls.State.CLIENT_EXPECT_ENCRYPTED_EXTENSIONS
            )

            # Client acknowledges the HANDSHAKE packet.
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertSentPackets(client, [0, 1, 0])

            # Server receives the ACK for a later HANDSHAKE packet, so it arms its
            # loss timer, which expires before its PTO.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(server.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(server.get_timer(), 0.1625)

            # Server's loss timer fires, it retransmits the lost HANDSHAKE packet.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1057])

            # Client completes the handshake.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertTrue(client._handshake_complete)

    def test_connect_with_lost_server_finished(self) -> None:
        """
        Check the handshake completes if the server's second datagram is lost.

        This datagram carries the end of the server's HANDSHAKE data: the rest of
        its Certificate, its CertificateVerify and its FINISHED. The client's ACKs
        are lost too, so the client's address is not validated when the server's
        PTO fires, and the anti-amplification limit only lets the server
        retransmit data the client mostly already has. The client's ACK and PING
        then validate its address, and the server sends the rest of its HANDSHAKE
        data.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE but the second
            # datagram is lost.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client only receives the first datagram and sends ACKs, which are
            # lost.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [0, 1, 0])
            self.assertEvents(client, [events.ProtocolNegotiated])

            # Server's PTO fires, it retransmits INITIAL + HANDSHAKE but its
            # anti-amplification budget only allows one full datagram and a small
            # one, which mostly carry data the client already has. Its PTO is not
            # armed again, so only the handshake timeout remains.
            now = self.advance_to_timer(now, server)
            with self.assertLogs("quic", level="DEBUG") as cm:
                server.handle_timer(now=now)
            self.assertIn(
                "Scheduled CRYPTO data of HANDSHAKE packets 1, 2 for retransmission",
                "\n".join(cm.output),
            )
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 71])
            self.assertAlmostEqual(server.get_timer(), 10.05)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [])

            # Client receives the datagrams and sends ACK.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            ack_items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(ack_items), [50])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [0, 2, 0])
            self.assertEvents(client, [])

            # Client's PTO fires, it sends a HANDSHAKE PING.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            ping_items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(ping_items), [45])
            self.assertAlmostEqual(client.get_timer(), 0.9)
            self.assertSentPackets(client, [0, 3, 0])
            self.assertEvents(client, [])

            # Server receives ACK + PING, which validate the client's address, so
            # it discards INITIAL and sends the rest of HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(ack_items[0][0], CLIENT_ADDR, now=now)
            server.receive_datagram(ping_items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1106])
            self.assertAlmostEqual(server.get_timer(), 0.65)
            self.assertSentPackets(server, [0, 1, 0])
            self.assertEvents(server, [])

            # Client receives HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [327])
            self.assertAlmostEqual(client.get_timer(), 0.65)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(client, HANDSHAKE_COMPLETED_EVENTS)

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.725)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.5)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_lost_server_handshake_and_full_congestion_window(
        self,
    ) -> None:
        """
        Check the server resends lost HANDSHAKE data when its congestion window
        is full of 1-RTT data.

        The server's certificate chain makes its HANDSHAKE data span three
        packets, and the second one is lost. The client cannot process the 1-RTT
        data which follows until the handshake completes. Once the server
        declares the HANDSHAKE packet lost, its congestion window is below bytes
        in flight, and no PTO is armed: the client acknowledged the other
        HANDSHAKE packets, and 1-RTT data does not arm the PTO before the
        handshake is confirmed (RFC 9002 section 6.2.1).
        """
        with client_and_server(
            handshake=False, server_certfile=SERVER_CERTFILE_WITH_CHAIN
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE and 1-RTT data, up
            # to the anti-amplification limit, which leaves no room for a probe, so
            # its PTO is not armed.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.send_stream_data(3, bytes(20000))
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200, 1138, 62])
            self.assertAlmostEqual(server.get_timer(), 10.05)  # handshake timeout
            self.assertSentPackets(server, [1, 3, 1])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # The second datagram is lost. Client receives the others, drops the
            # 1-RTT data and sends ACKs.
            now = self.advance_by_tick(now)
            for data, addr in [items[0], items[2], items[3]]:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [0, 1, 0])
            self.assertEvents(client, [events.ProtocolNegotiated])

            # Server receives ACKs, which validate the client's address, so it
            # sends 1-RTT data which fills the congestion window. It arms its loss
            # timer for the second HANDSHAKE packet.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200] * 10 + [1076])
            self.assertAlmostEqual(server.get_timer(), 0.1625)
            self.assertSentPackets(server, [0, 1, 12])
            self.assertEvents(server, [])
            self.assertEqual(server._loss.bytes_in_flight, 14338)
            self.assertEqual(server._loss.congestion_window, 14338)

            # Server's loss timer fires, it declares the HANDSHAKE packet lost
            # and resends its data although the congestion window is full.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            self.assertEqual(server._loss.bytes_in_flight, 13138)
            self.assertEqual(server._loss.congestion_window, 7169)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(server.get_timer(), 0.4125)
            self.assertSentPackets(server, [0, 1, 12])
            self.assertEvents(server, [])

            # Client receives HANDSHAKE, completes the handshake.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEvents(client, [events.HandshakeCompleted])

    def test_connect_with_lost_server_handshake_done(self) -> None:
        """
        Check the handshake is confirmed if the server's HANDSHAKE_DONE is lost.

        The server's PTO probe retransmits HANDSHAKE_DONE, without which the
        client cannot confirm the handshake, rather than a bare PING whose ACK
        would only then reveal the loss (RFC 9002 section 6.2.4). This is not a
        congestion event. Meanwhile, the client's PTO fires for its FINISHED,
        which the server never acknowledges as it discards its Handshake keys on
        receiving it.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.4)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, discards its Handshake keys and sends
            # HANDSHAKE_DONE which is lost.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertTrue(server._handshake_confirmed)
            self.assertTrue(server._spaces[tls.Epoch.HANDSHAKE].discarded)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)
            self.assertFalse(client._handshake_confirmed)

            # Client's PTO fires as its FINISHED was not acknowledged, it
            # retransmits FINISHED in two datagrams, which are lost.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [99, 99])
            self.assertAlmostEqual(client.get_timer(), 1.0)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(client, [])

            # Server's PTO fires, it retransmits HANDSHAKE_DONE without reducing
            # its congestion window.
            congestion_window = server._loss.congestion_window
            now = self.advance_to_timer(now, server)
            with self.assertLogs("quic", level="DEBUG") as cm:
                server.handle_timer(now=now)
            self.assertIn(
                "Scheduled data of ONE_RTT packet 3 for retransmission",
                "\n".join(cm.output),
            )
            self.assertTrue(server._handshake_done_pending)
            items = server.datagrams_to_send(now=now)
            self.assertFalse(server._handshake_done_pending)
            self.assertEqual(datagram_sizes(items), [225, 225])
            self.assertAlmostEqual(server.get_timer(), 0.975)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [])
            self.assertEqual(server._loss.congestion_window, congestion_window)

            # Client receives HANDSHAKE_DONE twice, confirms the handshake and
            # sends ACK.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            self.assertTrue(client._handshake_confirmed)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 0.725)
            self.assertSentPackets(client, [0, 0, 2])
            self.assertEvents(client, [])

            # Server receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertAlmostEqual(server.get_timer(), 60.525)  # idle timeout
            self.assertSentPackets(server, [0, 0, 0])
            self.assertEvents(server, [])

    def test_connect_with_lost_server_initial(self) -> None:
        """
        Check the handshake completes if the server's first datagram is lost.

        This datagram carries the server's INITIAL, so the client cannot decrypt
        the HANDSHAKE packet in the second datagram. It retransmits its INITIAL
        to speed up the handshake, and the server retransmits its INITIAL and
        HANDSHAKE on receiving duplicate CRYPTO data.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE but the first
            # datagram is lost.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client only receives the second datagram, which it cannot decrypt,
            # and retransmits INITIAL.
            now = self.advance_by_tick(now)
            with self.assertPacketsDropped(client, ["key_unavailable"]):
                client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives duplicate INITIAL, retransmits INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertAlmostEqual(server.get_timer(), 0.35)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.5)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.525)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.3)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_lost_server_initial_and_handshake(self) -> None:
        """
        Check the handshake completes if both of the server's datagrams are lost.

        The client's PTO fires and it retransmits its INITIAL in two datagrams.
        The server receives duplicate CRYPTO data and retransmits its INITIAL and
        HANDSHAKE to speed up the handshake, only once (RFC 9002 section 6.2.3).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # INITIAL + HANDSHAKE are lost, client's PTO fires and it retransmits
            # INITIAL in two datagrams.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 0.6)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives duplicate INITIAL twice, retransmits INITIAL +
            # HANDSHAKE once.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEqual(server.get_timer(), 0.45)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.6)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.625)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.4)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_lost_server_initial_and_handshake_amplification_limited(
        self,
    ) -> None:
        """
        Check the server stops retransmitting once it has sent three times the
        data it received from the client, whose address is not validated (RFC
        9000 section 8.1).

        The server's datagrams and the client's retransmitted INITIALs are lost,
        so the server's PTO fires having only received the client's first
        INITIAL. Less than a full datagram of budget is then left, so the server
        does not arm its PTO until it receives a datagram (RFC 9002 section
        6.2.2.1). The handshake completes once the client's next INITIAL gets
        through.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)

            # Server receives INITIAL, sends INITIAL + HANDSHAKE which are lost.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            network_path = server._network_paths[0]
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertFalse(network_path.is_validated)

            # Client's PTO fires, it retransmits INITIAL in two datagrams which
            # are lost.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 0.6)

            # Server's PTO fires, it only has enough anti-amplification budget left
            # to retransmit one full datagram and a small one, which are lost. Its
            # PTO is not armed again, so only the handshake timeout remains.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 71])
            self.assertAlmostEqual(server.get_timer(), 10.05)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEqual(network_path.bytes_received, 1200)
            self.assertEqual(network_path.bytes_sent, 3600)

            # Client's PTO fires, it retransmits INITIAL in two datagrams which
            # are lost.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 1.4)

            # Client's PTO fires, it retransmits INITIAL in two datagrams.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            self.assertAlmostEqual(client.get_timer(), 3.0)

            # Server receives both INITIALs, which raise its anti-amplification
            # budget, and retransmits INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1131])
            self.assertAlmostEqual(server.get_timer(), 1.85)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEqual(network_path.bytes_received, 3600)

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 1.8)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertTrue(client._handshake_complete)

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 1.825)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertTrue(server._handshake_complete)

            # Client receives HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertTrue(client._handshake_confirmed)

    def test_connect_with_lost_server_session_ticket_and_stream_data(self) -> None:
        """
        Check the server's PTO probes retransmit lost stream data even while its
        NewSessionTicket is unacknowledged.

        The server sends HANDSHAKE_DONE and NewSessionTicket, then the response to
        the client's request, and both are lost. Its PTO sends two probes (RFC
        9002 section 6.2.4): the first retransmits the oldest packet, the one with
        NewSessionTicket, and the second retransmits the response, which is then
        the oldest packet in flight. CRYPTO data in 1-RTT packets is not needed
        to complete the handshake (RFC 9001 section 4.5), so it does not take
        precedence over older data.
        """
        with client_and_server(
            client_kwargs={"session_ticket_handler": lambda ticket: None},
            handshake=False,
            server_kwargs={"session_ticket_handler": SessionTicketStore().add},
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED, then the
            # request.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            finished_items = client.datagrams_to_send(now=now)
            self.assertEqual(
                datagram_sizes(finished_items), CLIENT_HANDSHAKE_DATAGRAM_SIZES
            )
            client.send_stream_data(0, b"GET /index.html\r\n", end_stream=True)
            request_items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(request_items), [48])
            self.assertAlmostEqual(client.get_timer(), 0.4)
            self.assertSentPackets(client, [0, 1, 2])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE and NewSessionTicket,
            # which are lost.
            now = self.advance_by_tick(now)
            server.receive_datagram(finished_items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(datagram_sizes(server.datagrams_to_send(now=now)), [322])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Server receives the request, sends the response, which is lost.
            server.receive_datagram(request_items[0][0], CLIENT_ADDR, now=now)
            self.assertEvents(server, [events.StreamDataReceived])
            server.send_stream_data(0, b"HTTP/1.0 200 OK\r\n", end_stream=True)
            self.assertEqual(datagram_sizes(server.datagrams_to_send(now=now)), [53])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 2])

            # Client's PTO fires as its FINISHED was not acknowledged, it
            # retransmits FINISHED in two datagrams, which are lost.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            self.assertEqual(
                datagram_sizes(client.datagrams_to_send(now=now)), [99, 99]
            )
            self.assertAlmostEqual(client.get_timer(), 1.0)

            # Server's PTO fires, it retransmits HANDSHAKE_DONE and
            # NewSessionTicket in the first datagram, then the response, which is
            # then the oldest packet in flight, in the second.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [318, 49])
            self.assertAlmostEqual(server.get_timer(), 0.975)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEvents(server, [])

            # Client receives HANDSHAKE_DONE, NewSessionTicket and the response,
            # confirms the handshake and sends ACK.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            self.assertTrue(client._handshake_confirmed)
            self.assertEventsEqual(
                client,
                [
                    events.StreamDataReceived(
                        data=b"HTTP/1.0 200 OK\r\n", end_stream=True, stream_id=0
                    )
                ],
            )
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])

            # Server receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(server.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(server.get_timer(), 60.525)  # idle timeout
            self.assertSentPackets(server, [0, 0, 0])
            self.assertEvents(server, [])

    def test_connect_with_missing_client_finished_and_stream_data(self) -> None:
        """
        Check the server does not arm its PTO for 1-RTT data before the handshake
        is confirmed, as it cannot process acknowledgments for it until then.
        """

        def patch(client: QuicConnection) -> None:
            """
            Patch client to never send its FINISHED.
            """
            push_crypto_data = client._push_crypto_data

            def push_crypto_data_without_finished() -> None:
                client._crypto_buffers[tls.Epoch.HANDSHAKE].clear()
                push_crypto_data()

            client._push_crypto_data = (  # type: ignore[method-assign]
                push_crypto_data_without_finished
            )

        with client_and_server(client_patch=patch, handshake=False) as (
            client,
            server,
        ):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)

            # Server receives INITIAL, sends INITIAL + HANDSHAKE + 1-RTT.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.send_stream_data(3, b"settings")
            items = server.datagrams_to_send(now=now)
            self.assertSentPackets(server, [1, 2, 1])

            # Client receives INITIAL + HANDSHAKE + 1-RTT, sends ACKs but no FINISHED.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)

            # Server receives ACKs, only 1-RTT data remains in flight.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            self.assertSentPackets(server, [0, 0, 1])

            # The PTO is not armed, only the handshake timeout remains.
            self.assertAlmostEqual(server.get_timer(), 10.05)

    def test_connect_with_retry(self) -> None:
        """
        Check the client answers a Retry with the same ClientHello (RFC 9000
        section 17.2.5.3), and resets its loss recovery state (RFC 9002 section
        6.3).
        """
        retry_source_cid = bytes.fromhex("85abb547bf28be97")
        with client_and_server(
            handshake=False,
            server_kwargs={"retry_source_connection_id": retry_source_cid},
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            client_random = client.tls.client_random
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEqual(client._loss.bytes_in_flight, 330)
            self.assertEvents(client, [])

            # Server receives INITIAL, sends a Retry.
            now = self.advance_by_tick(now)
            retry = encode_quic_retry(
                version=client._version,
                source_cid=retry_source_cid,
                destination_cid=client.host_cid,
                original_destination_cid=client.original_destination_connection_id,
                retry_token=bytes(16),
            )

            # Client receives the Retry, sends INITIAL with the same ClientHello.
            now = self.advance_by_tick(now)
            client.receive_datagram(retry, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEqual(client._loss.bytes_in_flight, 346)  # with the token
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(server.tls.client_random, client_random)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1139])
            self.assertAlmostEqual(server.get_timer(), 0.35)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.5)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.525)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.3)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_connect_with_version_negotiation(self) -> None:
        """
        Check the client answers a Version Negotiation packet with a new first
        flight, which replaces the previous one in bytes in flight (RFC 9368
        section 2.1).
        """
        with client_and_server(
            handshake=False,
            server_options={"supported_versions": [QuicProtocolVersion.VERSION_2]},
        ) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL in version 1.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEqual(client._loss.bytes_in_flight, 330)
            self.assertEvents(client, [])

            # Server receives INITIAL, sends a Version Negotiation packet.
            now = self.advance_by_tick(now)
            version_negotiation = encode_quic_version_negotiation(
                source_cid=client._peer_cid.cid,
                destination_cid=client.host_cid,
                supported_versions=[QuicProtocolVersion.VERSION_2],
            )

            # Client receives the Version Negotiation packet, sends INITIAL in
            # version 2.
            now = self.advance_by_tick(now)
            client.receive_datagram(version_negotiation, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.3)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEqual(client._loss.bytes_in_flight, 330)
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1125])
            self.assertAlmostEqual(server.get_timer(), 0.35)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.5)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )
            self.assertEqual(client._version, QuicProtocolVersion.VERSION_2)

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.525)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.3)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEqual(client._loss.bytes_in_flight, 0)
            self.assertEvents(client, [])

    def test_connect_without_loss(self) -> None:
        """
        Check the handshake completes in the absence of loss.

        This is the reference sequence for the tests with lost packets.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Client sends INITIAL.
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertEqual(client.get_timer(), 0.2)
            self.assertSentPackets(client, [1, 0, 0])
            self.assertEvents(client, [])

            # Server receives INITIAL, sends INITIAL + HANDSHAKE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), SERVER_INITIAL_DATAGRAM_SIZES)
            self.assertAlmostEqual(server.get_timer(), 0.25)
            self.assertSentPackets(server, [1, 2, 0])
            self.assertEvents(server, [events.ProtocolNegotiated])

            # Client receives INITIAL + HANDSHAKE, sends FINISHED.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client.receive_datagram(items[1][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), CLIENT_HANDSHAKE_DATAGRAM_SIZES)
            self.assertAlmostEqual(client.get_timer(), 0.4)
            self.assertSentPackets(client, [0, 1, 1])
            self.assertEvents(
                client, [events.ProtocolNegotiated] + HANDSHAKE_COMPLETED_EVENTS
            )

            # Server receives FINISHED, sends HANDSHAKE_DONE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [229])
            self.assertAlmostEqual(server.get_timer(), 0.425)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, HANDSHAKE_COMPLETED_EVENTS)

            # Client receives HANDSHAKE_DONE, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 60.2)  # idle timeout
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEvents(client, [])

    def test_get_statistics(self) -> None:
        """
        Check the statistics follow the RTT samples and the congestion window.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)

            # Before the first RTT sample, only the congestion window is known.
            self.assertEqual(
                client.get_statistics(),
                QuicConnectionStatistics(
                    smoothed_rtt=None,
                    min_rtt=None,
                    latest_rtt=None,
                    rtt_variance=None,
                    congestion_window=12000,
                ),
            )

            # The handshake gives the client 100 ms RTT samples.
            now = self.handshake(client, server, now=0.0)
            stats = client.get_statistics()
            self.assertAlmostEqual(stats.smoothed_rtt, 0.1)
            self.assertAlmostEqual(stats.min_rtt, 0.1)
            self.assertAlmostEqual(stats.latest_rtt, 0.1)
            self.assertAlmostEqual(stats.rtt_variance, 0.0375)
            self.assertEqual(stats.congestion_window, 13047)

            # The statistics are a snapshot.
            with self.assertRaises(FrozenInstanceError):
                stats.smoothed_rtt = 0.0  # type: ignore[misc]

            # Client sends stream data, which takes two ticks to reach the server.
            client.send_stream_data(0, b"ping")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [35])
            now = self.advance_by_tick(now)
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)

            # Client receives the ACK, a 150 ms RTT sample.
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            stats = client.get_statistics()
            self.assertAlmostEqual(stats.smoothed_rtt, 0.10625)
            self.assertAlmostEqual(stats.min_rtt, 0.1)
            self.assertAlmostEqual(stats.latest_rtt, 0.15)
            self.assertAlmostEqual(stats.rtt_variance, 0.040625)
            self.assertEqual(stats.congestion_window, 13082)

            # Client sends two packets, the first of which is lost.
            client.send_stream_data(0, b"lost")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36])
            client.send_stream_data(0, b"received")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [40])
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)

            # Client receives the ACK of the second packet, a 100 ms RTT sample.
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [34])
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            stats = client.get_statistics()
            self.assertAlmostEqual(stats.smoothed_rtt, 0.10546875)
            self.assertAlmostEqual(stats.min_rtt, 0.1)
            self.assertAlmostEqual(stats.latest_rtt, 0.1)
            self.assertAlmostEqual(stats.rtt_variance, 0.03203125)
            self.assertEqual(stats.congestion_window, 13122)

            # The first packet is declared lost when the loss timer fires, which
            # halves the congestion window.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            self.assertEqual(client.get_statistics().congestion_window, 6561)

    def test_idle_timeout_restarted_on_send(self) -> None:
        """
        Check the idle timer restarts when sending the first ack-eliciting packet
        since the last packet was received, but not when sending later ones, so
        PTO probes do not keep an unresponsive connection open (RFC 9000 section
        10.1).
        """
        with client_and_server(
            client_options={"idle_timeout": 2.0}, handshake=False
        ) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.assertAlmostEqual(client.get_timer(), 2.2)  # idle timeout
            self.assertAlmostEqual(server.get_timer(), 2.25)  # idle timeout

            # Client sends stream data after a pause, which is lost. This restarts
            # its idle timer.
            now += 0.5
            client.send_stream_data(0, b"ping")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [35])
            self.assertAlmostEqual(client.get_timer(), 1.125)
            self.assertSentPackets(client, [0, 0, 2])

            # Client's PTO fires, its two probes are lost.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36, 36])
            self.assertAlmostEqual(client.get_timer(), 1.675)
            self.assertSentPackets(client, [0, 0, 2])
            self.assertEvents(client, [])

            # Client's PTO fires again, its two probes are lost.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36, 36])
            self.assertAlmostEqual(client.get_timer(), 2.775)
            self.assertSentPackets(client, [0, 0, 2])
            self.assertEvents(client, [])

            # Server's idle timer expires, as it received nothing since the
            # handshake.
            now = self.advance_to_timer(now, server)
            self.assertAlmostEqual(now, 2.25)
            server.handle_timer(now=now)
            self.assertEqual(server.datagrams_to_send(now=now), [])
            self.assertIsNone(server.get_timer())
            self.assertEvents(server, [events.ConnectionTerminated])

            # Client's PTO fires again, its two probes are lost. The idle timer was
            # not restarted by the probes.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36, 36])
            self.assertAlmostEqual(client.get_timer(), 2.85)  # idle timeout
            self.assertSentPackets(client, [0, 0, 2])
            self.assertEvents(client, [])

            # Client's idle timer expires.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertIsNone(client.get_timer())
            self.assertEvents(client, [events.ConnectionTerminated])

    def test_idle_timeout_then_handle_timer(self) -> None:
        """
        Check handling the timer of a terminated connection has no effect, so an
        application may fire a timer it armed before the connection terminated.
        """
        with client_and_server(
            client_options={"idle_timeout": 2.0}, handshake=False
        ) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.assertAlmostEqual(client.get_timer(), 2.2)  # idle timeout

            # Client's idle timer expires.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertIsNone(client.get_timer())
            self.assertEvents(client, [events.ConnectionTerminated])

            # Client handles the same timer again.
            client.handle_timer(now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertIsNone(client.get_timer())
            self.assertEvents(client, [])

    def test_migrate_after_probing(self) -> None:
        """
        Check the server answers a client probing a new path, and validates the
        path before the client migrates to it.

        The server sends PATH_RESPONSE and its own PATH_CHALLENGE on the probed
        path (RFC 9000 sections 8.2.2 and 9.6.3), using a connection ID reserved
        for that path, without changing the one used on the active path (RFC
        9000 section 9.5). When the client migrates, the server switches to the
        reserved connection ID and is not limited by anti-amplification.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client probes a new path with a new connection ID.
            probe_cid = client._peer_cid_available.pop(0)
            challenge = os.urandom(8)
            client._network_paths[0].local_challenges.append(challenge)
            data = self.probing_datagram(
                client, probe_cid, QuicFrameType.PATH_CHALLENGE, challenge
            )
            self.assertEqual(len(data), 1200)

            # Server receives the probe, sends ACK on the active path and
            # PATH_RESPONSE + PATH_CHALLENGE on the probed path.
            now = self.advance_by_tick(now)
            server.receive_datagram(data, NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(
                [(len(data), addr) for data, addr in items],
                [(32, CLIENT_ADDR), (1200, NEW_CLIENT_ADDR)],
            )
            self.assertAlmostEqual(server.get_timer(), 0.6375)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEvents(server, [])
            self.assertEqual(server.get_peer_address(), CLIENT_ADDR)
            self.assertEqual(server._peer_cid.sequence_number, 0)
            self.assertEqual(server._network_paths[1].peer_cid.sequence_number, 1)
            self.assertEqual(len(self.path_challenges(server)), 1)

            # Client receives ACK, PATH_RESPONSE matching its challenge and
            # PATH_CHALLENGE. It sends ACK on its active path and PATH_RESPONSE on
            # the probed path.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            self.assertEqual(len(client._network_paths[0].local_challenges), 0)
            server_challenge = client._network_paths[0].remote_challenges.popleft()
            data = self.probing_datagram(
                client, probe_cid, QuicFrameType.PATH_RESPONSE, server_challenge
            )
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])

            # Server receives ACK and PATH_RESPONSE, the probed path is validated.
            now = self.advance_by_tick(now)
            for item in items:
                server.receive_datagram(item[0], CLIENT_ADDR, now=now)
            server.receive_datagram(data, NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(
                [(len(data), addr) for data, addr in items], [(32, CLIENT_ADDR)]
            )
            self.assertAlmostEqual(server.get_timer(), 60.5)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [])
            self.assertEqual(server.get_peer_address(), CLIENT_ADDR)
            self.assertTrue(server._network_paths[1].is_validated)

            # Client receives ACK, migrates to the probed path and sends data.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            client._peer_cid = probe_cid
            client.send_stream_data(0, bytes(3000))
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200, 697])

            # Server receives the data on the probed path, switches to it with the
            # reserved connection ID, and is not limited by anti-amplification.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, NEW_CLIENT_ADDR, now=now)
            self.assertEqual(server.get_peer_address(), NEW_CLIENT_ADDR)
            self.assertEqual(server._peer_cid.sequence_number, 1)
            self.assertEqual(server._retire_connection_ids, [0])
            server.send_stream_data(1, bytes(3000))
            items = server.datagrams_to_send(now=now)
            self.assertEqual(
                [(len(data), addr) for data, addr in items],
                [
                    (1200, NEW_CLIENT_ADDR),
                    (1200, NEW_CLIENT_ADDR),
                    (704, NEW_CLIENT_ADDR),
                ],
            )
            self.assertEqual(server._retire_connection_ids, [])
            self.assertEvents(server, [events.StreamDataReceived] * 3)

    def test_migrate_after_probing_with_lost_path_challenge(self) -> None:
        """
        Check the server validates the client's new address when the client
        migrates after its PATH_CHALLENGE was answered, but the server's own
        PATH_CHALLENGE on the probed path was lost.

        A PATH_CHALLENGE on a path which is not the active one is not sent
        again, so the server starts validating the path afresh when the client
        migrates to it (RFC 9000 section 9.3).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client probes a new path with a new connection ID.
            probe_cid = client._peer_cid_available.pop(0)
            challenge = os.urandom(8)
            client._network_paths[0].local_challenges.append(challenge)
            data = self.probing_datagram(
                client, probe_cid, QuicFrameType.PATH_CHALLENGE, challenge
            )

            # Server receives the probe, sends ACK on the active path and
            # PATH_RESPONSE + PATH_CHALLENGE on the probed path, which is lost.
            now = self.advance_by_tick(now)
            server.receive_datagram(data, NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(
                [(len(data), addr) for data, addr in items],
                [(32, CLIENT_ADDR), (1200, NEW_CLIENT_ADDR)],
            )
            self.assertEqual(len(self.path_challenges(server)), 1)

            # Client receives ACK, migrates to the probed path and sends data.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            client._peer_cid = probe_cid
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])

            # Server receives the data on the probed path, switches to it with the
            # reserved connection ID and sends a new PATH_CHALLENGE, padded up to
            # the anti-amplification limit.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            self.assertEqual(server.get_peer_address(), NEW_CLIENT_ADDR)
            self.assertFalse(server._network_paths[0].is_validated)
            self.assertEqual(server._peer_cid.sequence_number, 1)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(len(self.path_challenges(server)), 2)
            self.assertEqual(
                [addr for data, addr in items], [NEW_CLIENT_ADDR] * len(items)
            )
            self.assertIsNotNone(server._path_validation_deadline())

            # Client receives PATH_CHALLENGE, sends PATH_RESPONSE.
            now = self.advance_by_tick(now)
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])

            # Server receives PATH_RESPONSE, the path is validated.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            self.assertTrue(server._network_paths[0].is_validated)
            self.assertIsNone(server._path_validation_deadline())

    def test_migrate_amplification_limit_ack_size(self) -> None:
        """
        Check the server only arms its ACK timer on a path the client migrated to
        if the anti-amplification limit leaves room for an ACK: 1 byte of header,
        an 8-byte connection ID, a 2-byte packet number, 33 bytes reserved for
        the ACK frame and a 16-byte AEAD tag. A probe would carry the ACK and a
        new PATH_CHALLENGE, so it does not arm the PTO either.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client changes address and sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])

            # Server receives the data, sends an ACK and a PATH_CHALLENGE padded up
            # to the anti-amplification limit.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * 39])
            self.assertAlmostEqual(server.get_timer(), 1.1125)

            # Client sends a PING.
            client.send_ping(1)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])

            # Server receives the PING without the budget it brings, so it cannot
            # send its ACK.
            network_path = server._network_paths[0]
            network_path.bytes_sent += 3 * 29
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertAlmostEqual(server.get_timer(), 1.1125)

            # 59 bytes of budget still leave no room for the ACK or a probe.
            network_path.bytes_sent -= 59
            self.assertAlmostEqual(server.get_timer(), 1.1125)

            # 60 bytes do for the ACK, so the ACK timer is armed.
            network_path.bytes_sent -= 1
            self.assertAlmostEqual(server.get_timer(), 0.45)

            # Server's ACK timer fires, it sends the ACK.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertEqual(items[0][1], NEW_CLIENT_ADDR)
            self.assertAlmostEqual(server.get_timer(), 1.1125)
            self.assertEqual(self.acked_ranges(server)[-1], [[4, 6]])

    def test_migrate_amplification_limit_probe_size(self) -> None:
        """
        Check the server only arms its PTO on a path the client migrated to if
        the anti-amplification limit leaves room for a probe (RFC 9002 section
        6.2.2.1), which starts with a new PATH_CHALLENGE: 1 byte of header, an
        8-byte connection ID, a 2-byte packet number, a 9-byte PATH_CHALLENGE
        frame and a 16-byte AEAD tag.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client changes address and sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])

            # Server receives the data, sends a PATH_CHALLENGE padded up to the
            # anti-amplification limit, which leaves no room for a probe.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * 39])
            self.assertAlmostEqual(server.get_timer(), 1.1125)

            # Client receives PATH_CHALLENGE, sends PATH_RESPONSE which is lost.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.6875)

            # 35 bytes of budget still leave no room for a probe.
            network_path = server._network_paths[0]
            network_path.bytes_sent -= 35
            self.assertAlmostEqual(server.get_timer(), 1.1125)

            # 36 bytes do, so the PTO is armed.
            network_path.bytes_sent -= 1
            self.assertAlmostEqual(server.get_timer(), 0.6375)

            # Server's PTO fires, it sends a new PATH_CHALLENGE which fits exactly.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36])
            self.assertEqual(items[0][1], NEW_CLIENT_ADDR)
            self.assertEqual(len(self.path_challenges(server)), 2)

    def test_migrate_amplification_limit_with_pacing(self) -> None:
        """
        Check the server does not keep its pacing timer while the
        anti-amplification limit leaves no room for a due ACK, which is not paced
        (RFC 9002 section 7.7).
        """
        with client_and_server(handshake=False) as (client, server):
            server._loss._pacer = QuicPacketPacer(
                max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE
            )
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client changes address and sends a PING.
            client.send_ping(1)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])

            # Server sends data until pacing holds it back.
            now = self.advance_by_tick(now)
            server.send_stream_data(1, bytes(30000))
            server_items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(server_items), [1200] * 4)
            self.assertAlmostEqual(server.get_timer(), 0.40824289)
            self.assertSentPackets(server, [0, 0, 4])

            # Server receives the PING without the budget it brings, so it cannot
            # send its ACK.
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            server._network_paths[0].bytes_sent += 3 * 29
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertAlmostEqual(server.get_timer(), 0.40824289)
            self.assertEvents(server, [])

            # Server's pacing timer fires, but the ACK still has no room and comes
            # before the data, so only the idle timer is armed.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertAlmostEqual(server.get_timer(), 60.4)
            self.assertSentPackets(server, [0, 0, 4])
            self.assertEvents(server, [])

    def test_migrate_to_spoofed_address(self) -> None:
        """
        Check the server sends no more than three times the data received from
        an address it cannot validate, then reverts to the client's address.

        An attacker rewrites the source address of a client packet and drops the
        client's subsequent packets. The server's PATH_CHALLENGE exhausts the
        anti-amplification limit of the spoofed address, so its PTO is not armed
        (RFC 9002 section 6.2.2.1). Validation is abandoned after three times the
        PTO (RFC 9000 section 8.2.4), and the server reverts to the last validated
        address (RFC 9000 section 9.3.2), where its expired PTO fires.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.watch_timers(server)

            # Client sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])

            # Server receives the data from the spoofed address, sends a
            # PATH_CHALLENGE padded up to the anti-amplification limit, which
            # leaves no room for a probe, so its PTO is not armed.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], SPOOFED_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * 39])
            self.assertEqual(items[0][1], SPOOFED_ADDR)
            self.assertAlmostEqual(server.get_timer(), 1.1125)
            self.assertAlmostEqual(server._path_validation_deadline(), 1.1125)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [events.StreamDataReceived])
            self.assertEqual(len(self.path_challenges(server)), 1)

            # Server abandons path validation and reverts to the client's
            # address, where its PTO has expired.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            self.assertEqual(
                [path.addr for path in server._network_paths], [CLIENT_ADDR]
            )
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertAlmostEqual(server.get_timer(), 0.6375)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [])

            # Server's PTO fires, it sends its probe to the client's address.
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])
            self.assertEqual(items[0][1], CLIENT_ADDR)
            self.assertAlmostEqual(server.get_timer(), 1.5875)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [])

    def test_migrate_to_spoofed_address_with_many_ack_ranges(self) -> None:
        """
        Check the server limits the number of ACK ranges it keeps and the size of
        its ACK frames (RFC 9000 section 13.2.3), so a client which skips packet
        numbers cannot make it exceed the anti-amplification limit of an address
        it cannot validate (RFC 9000 section 8).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.watch_timers(server)

            # Client sends PINGs, skipping a packet number after each one, which
            # the server receives. Only the newest ACK ranges are kept.
            for uid in range(100):
                client.send_ping(uid)
                items = client.datagrams_to_send(now=now)
                client._packet_number += 1
                server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            ack_queue = server._spaces[tls.Epoch.ONE_RTT].ack_queue
            self.assertEqual(len(ack_queue), 64)
            self.assertEqual(ack_queue[0], range(77, 78))
            self.assertEqual(ack_queue[-1], range(203, 204))

            # Client sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])

            # Server receives the data from the spoofed address as its ACK timer
            # fires, sends an ACK which omits the oldest ranges and a
            # PATH_CHALLENGE, up to the anti-amplification limit, which leaves no
            # room for a probe, so its PTO is not armed.
            now = self.advance_to_timer(now, server)
            server.receive_datagram(items[0][0], SPOOFED_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * 39])
            self.assertEqual(items[0][1], SPOOFED_ADDR)
            self.assertAlmostEqual(server.get_timer(), 1.0625)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [events.StreamDataReceived])
            acked_ranges = self.acked_ranges(server)[-1]
            self.assertEqual(len(acked_ranges), 21)
            self.assertEqual(acked_ranges[0], [165, 165])
            self.assertEqual(acked_ranges[-1], [205, 205])
            self.assertEqual(len(self.path_challenges(server)), 1)

    def test_migrate_with_lost_path_challenge(self) -> None:
        """
        Check the server sends a new PATH_CHALLENGE when one is lost.

        The server's PTO declares the packet carrying the PATH_CHALLENGE lost,
        and its probe carries a new PATH_CHALLENGE with new data (RFC 9000
        section 8.2.1), padded up to the anti-amplification limit.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client changes address and sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])

            # Server receives the data, sends a PATH_CHALLENGE which is lost. It
            # exhausts the anti-amplification limit, so the PTO is not armed.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * 39])
            self.assertAlmostEqual(server.get_timer(), 1.1125)
            self.assertAlmostEqual(server._path_validation_deadline(), 1.1125)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [events.StreamDataReceived])

            # Client sends more data.
            client.send_stream_data(0, b"89abcdef")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [40])

            # Server receives the data, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 0.6375)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEvents(server, [events.StreamDataReceived])

            # Client receives ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertSentPackets(client, [0, 0, 0])

            # Server's PTO fires, it sends a new PATH_CHALLENGE padded up to the
            # anti-amplification limit.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * (39 + 40) - 3 * 39 - 32])
            self.assertAlmostEqual(server.get_timer(), 1.1125)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEvents(server, [])
            challenges = self.path_challenges(server)
            self.assertEqual(len(challenges), 2)
            self.assertNotEqual(challenges[0], challenges[1])

            # Client receives PATH_CHALLENGE, sends PATH_RESPONSE.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.925)
            self.assertSentPackets(client, [0, 0, 1])

            # Server receives PATH_RESPONSE, the path is validated.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            self.assertTrue(server._network_paths[0].is_validated)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.7375)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [])

    def test_migrate_with_small_datagram_and_ack_due(self) -> None:
        """
        Check the server only reserves room for the first ACK range, so it can
        send an ACK in a datagram with little room left.

        The server's ACK timer fires as it receives a small datagram from an
        address it cannot validate. Its anti-amplification limit leaves room for
        an ACK and a PATH_CHALLENGE (RFC 9000 section 8).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.watch_timers(server)

            # Client sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])

            # Server receives the data, arms its ACK timer.
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertAlmostEqual(server.get_timer(), 0.35)
            self.assertEvents(server, [events.StreamDataReceived])

            # Client sends a PING.
            client.send_ping(1)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])

            # Server receives the PING from a new address as its ACK timer fires,
            # sends an ACK and a PATH_CHALLENGE, up to the anti-amplification
            # limit, which leaves no room for a probe, so its PTO is not armed.
            now = self.advance_to_timer(now, server)
            server.receive_datagram(items[0][0], SPOOFED_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * 29])
            self.assertEqual(items[0][1], SPOOFED_ADDR)
            self.assertAlmostEqual(server.get_timer(), 1.0625)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [])
            self.assertEqual(self.acked_ranges(server)[-1], [[4, 6]])
            self.assertEqual(len(self.path_challenges(server)), 1)

    def test_migrate_without_loss(self) -> None:
        """
        Check the server validates the client's new address in the absence of
        loss.

        This is the reference sequence for the tests with lost packets.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client changes address and sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])

            # Server receives the data, sends a PATH_CHALLENGE padded up to the
            # anti-amplification limit, which leaves no room for a probe, so its
            # PTO is not armed.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            self.assertEqual(server.get_peer_address(), NEW_CLIENT_ADDR)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * 39])
            self.assertEqual(items[0][1], NEW_CLIENT_ADDR)
            self.assertAlmostEqual(server.get_timer(), 1.1125)
            self.assertAlmostEqual(server._path_validation_deadline(), 1.1125)
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [events.StreamDataReceived])

            # Client receives PATH_CHALLENGE, sends PATH_RESPONSE.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            self.assertAlmostEqual(client.get_timer(), 0.6875)
            self.assertSentPackets(client, [0, 0, 1])

            # Server receives PATH_RESPONSE, the path is validated.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            self.assertTrue(server._network_paths[0].is_validated)
            self.assertIsNone(server._path_validation_deadline())
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.5)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEvents(server, [])

            # Client receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertAlmostEqual(client.get_timer(), 60.55)  # idle timeout
            self.assertSentPackets(client, [0, 0, 0])

    def test_migrate_without_validated_path(self) -> None:
        """
        Check the server closes the connection silently when path validation
        fails and it has no validated address to revert to (RFC 9000 section
        9.3.2).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.watch_timers(server)

            # Client changes address and sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)

            # Server receives the data, sends a PATH_CHALLENGE which is lost.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [3 * 39])
            self.assertAlmostEqual(server._path_validation_deadline(), 1.1125)
            self.assertEvents(server, [events.StreamDataReceived])

            # Server has no state about its previous address.
            server._network_paths.pop(1)

            # Server abandons path validation and closes the connection without
            # sending anything.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [])
            self.assertIsNone(server.get_timer())
            event = server.next_event()
            assert isinstance(event, events.ConnectionTerminated)
            self.assertEqual(event.error_code, QuicErrorCode.NO_VIABLE_PATH)
            self.assertEqual(event.reason_phrase, "No validated network path")

    def test_path_mtu_discovery(self) -> None:
        """
        Check the client probes for a larger datagram size, and uses it once the
        probe is acknowledged (RFC 8899 section 5.2).
        """
        with client_and_server(
            client_options={"max_datagram_frame_size": 65536},
            handshake=False,
            server_options={"max_datagram_frame_size": 65536},
        ) as (client, server):
            self.watch_timers(client, server)
            client.enable_path_mtu_discovery()

            # Nothing is probed until the handshake is confirmed.
            client.connect(SERVER_ADDR, now=0.0)
            now = 0.0
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            now = self.advance_by_tick(now)
            for data, _ in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(max(datagram_sizes(items)), 1200)
            now = self.advance_by_tick(now)
            for data, _ in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)

            # Server confirms the handshake.
            items = server.datagrams_to_send(now=now)
            now = self.advance_by_tick(now)
            for data, _ in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)

            # Client sends a probe, then an ACK. It keeps its datagram size.
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items)[0], 1452)
            self.assertEqual(client._max_datagram_size, 1200)
            self.assertEqual(client.get_datagram_frame_capacity(), 1158)

            # Server receives the probe, sends ACK.
            now = self.advance_by_tick(now)
            for data, _ in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)

            # Client receives ACK, uses the larger size. The search is over.
            now = self.advance_by_tick(now)
            for data, _ in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            self.assertEqual(client.get_datagram_frame_capacity(), 1410)
            client.send_stream_data(0, bytes(3000))
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1452, 1452, 193])

            # The change was logged.
            log = client.configuration.quic_logger.to_dict()
            self.assertEqual(
                [
                    event["data"]
                    for event in log["traces"][0]["events"]
                    if event["name"] == "quic:mtu_updated"
                ],
                [{"new": 1452, "old": 1200}],
            )

    def test_path_mtu_discovery_black_hole(self) -> None:
        """
        Check the client returns to the smallest datagram size when the path stops
        carrying larger datagrams (RFC 8899 section 4.3).
        """
        with client_and_server(
            client_options={"max_datagram_frame_size": 65536},
            handshake=False,
            server_options={"max_datagram_frame_size": 65536},
        ) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            now = self.discover_path_mtu(client, server, now=now)
            self.assertEqual(client._max_datagram_size, 1452)

            # Client sends large datagrams, which are all lost. The congestion
            # window holds back the last six ones.
            for i in range(15):
                client.send_datagram_frame(bytes(1400))
            client.send_datagram_frame(b"small")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1430] * 10)
            self.assertEqual(len(client._datagrams_pending), 6)
            self.assertAlmostEqual(client.get_timer(), 0.6875)

            # Client's PTO fires, its two probes are lost.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1431, 1431])
            self.assertEqual(client._max_datagram_size, 1452)
            self.assertAlmostEqual(client.get_timer(), 1.1625)

            # Client's PTO fires again, its two probes are lost.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1431, 1431])
            self.assertEqual(client._max_datagram_size, 1452)
            self.assertAlmostEqual(client.get_timer(), 2.1125)

            # Client's PTO fires a third time, it returns to the smallest size. It
            # drops the datagram which no longer fits, then sends the last one and a
            # PING.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            self.assertEqual(client._max_datagram_size, 1200)
            self.assertEqual(client.get_datagram_frame_capacity(), 1158)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [35, 29])

            # Server receives the datagram and PING, sends ACK.
            now = self.advance_by_tick(now)
            for data, _ in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)

            # Client receives ACK. It does not probe again yet.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertSentPackets(client, [0, 0, 0])

    def test_path_mtu_discovery_black_hole_single_datagrams(self) -> None:
        """
        Check the client also returns to the smallest datagram size when it only
        sends one large datagram at a time. Each PTO schedules the lost datagram's
        packet for retransmission, and the acknowledgment of the PING which follows
        resets the PTO count.
        """
        with client_and_server(
            client_options={"max_datagram_frame_size": 65536},
            handshake=False,
            server_options={"max_datagram_frame_size": 65536},
        ) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            now = self.discover_path_mtu(client, server, now=now)

            for expected_size in (1452, 1452, 1200):
                self.assertEqual(client._max_datagram_size, 1452)

                # Client sends a large datagram, which is lost.
                client.send_datagram_frame(bytes(1400))
                items = client.datagrams_to_send(now=now)
                self.assertEqual(datagram_sizes(items), [1430])

                # Client's PTO fires, it sends a PING.
                now = self.advance_to_timer(now, client)
                client.handle_timer(now=now)
                items = client.datagrams_to_send(now=now)
                self.assertEqual(datagram_sizes(items), [29])

                # Server receives PING, sends ACK.
                now = self.advance_by_tick(now)
                server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
                items = server.datagrams_to_send(now=now)

                # Client receives ACK.
                now = self.advance_by_tick(now)
                client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
                self.assertEqual(client.datagrams_to_send(now=now), [])
                self.assertEqual(client._max_datagram_size, expected_size)

    def test_path_mtu_discovery_congestion_limited(self) -> None:
        """
        Check the client only sends a probe when the congestion window has room for
        it (RFC 9000 section 14.4).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            client.enable_path_mtu_discovery()

            # The congestion window has room for a full datagram, but not a probe.
            client._loss._cc.congestion_window = 1451
            self.assertEqual(client.datagrams_to_send(now=now), [])

            client._loss._cc.congestion_window = 1452
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1452])

    def test_path_mtu_discovery_congestion_limited_transfer(self) -> None:
        """
        Check stream data does not use the room which a probe is waiting for, as
        the probe would otherwise wait until the end of the transfer.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client fills its congestion window with stream data.
            client._loss._cc.congestion_window = 2400
            client.send_stream_data(0, bytes(10000))
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 1200])
            client.enable_path_mtu_discovery()

            # Server receives the first datagram, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.send_ping(0)
            acks = server.datagrams_to_send(now=now)

            # Client receives ACK. There is room for stream data, but not for the
            # probe, so it only sends an ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(acks[0][0], SERVER_ADDR, now=now)
            client._loss._cc.congestion_window = 2400
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            self.assertEqual(client._loss.bytes_in_flight, 1200)
            self.assertEqual(datagram_sizes(client.datagrams_to_send(now=now)), [32])

            # Server receives the second datagram, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[1][0], CLIENT_ADDR, now=now)
            server.send_ping(1)
            acks = server.datagrams_to_send(now=now)

            # Client receives ACK, sends the probe then more stream data.
            now = self.advance_by_tick(now)
            client.receive_datagram(acks[0][0], SERVER_ADDR, now=now)
            client._loss._cc.congestion_window = 2400
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1452, 948])

    def test_path_mtu_discovery_enabled_twice(self) -> None:
        """
        Check enabling discovery again keeps the size which was found.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            now = self.discover_path_mtu(client, server, now=now)

            client.enable_path_mtu_discovery()
            self.assertEqual(client._max_datagram_size, 1452)

    def test_path_mtu_discovery_max_datagram_size(self) -> None:
        """
        Check the client only uses the maximum datagram size it was configured with
        once a probe of that size is acknowledged.
        """
        with client_and_server(
            client_options={"max_datagram_size": 3000}, handshake=False
        ) as (client, server):
            self.watch_timers(client, server)
            self.assertEqual(client._max_datagram_size, 3000)
            self.assertEqual(client._loss.congestion_window, 30000)
            client.enable_path_mtu_discovery()

            # Client starts with the smallest size, which also sets its initial
            # congestion window (RFC 9002 section 7.2).
            self.assertEqual(client._loss.congestion_window, 12000)
            client.connect(SERVER_ADDR, now=0.0)
            items = client.datagrams_to_send(now=0.0)
            self.assertEqual(datagram_sizes(items), [1200])
            now = self.advance_by_tick(0.0)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            now = self.advance_by_tick(now)
            for data, _ in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(max(datagram_sizes(items)), 1200)
            now = self.advance_by_tick(now)
            for data, _ in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)

            # Server confirms the handshake.
            items = server.datagrams_to_send(now=now)
            now = self.advance_by_tick(now)
            for data, _ in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)

            # Client sends a probe of the maximum size.
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items)[0], 3000)
            self.assertEqual(client._max_datagram_size, 1200)

            # Server receives the probe, sends ACK.
            now = self.advance_by_tick(now)
            for data, _ in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)

            # Client receives ACK, uses the maximum size.
            now = self.advance_by_tick(now)
            for data, _ in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            self.assertEqual(client._max_datagram_size, 3000)

    def test_path_mtu_discovery_max_udp_payload_size(self) -> None:
        """
        Check the client does not probe sizes above the peer's limit (RFC 9000
        section 18.2).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            client._apply_transport_parameters(
                QuicTransportParameters(max_udp_payload_size=1300)
            )

            client.enable_path_mtu_discovery()
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1300])

    def test_path_mtu_discovery_migrate(self) -> None:
        """
        Check the server returns to the smallest datagram size when the client
        migrates, and only probes the new path once it is validated, as each path
        has its own MTU (RFC 9000 section 14.2).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            now = self.discover_path_mtu(server, client, now=now)
            self.assertEqual(server._max_datagram_size, 1452)

            # Client changes address and sends some data.
            client.send_stream_data(0, bytes(500))
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [531])

            # Server receives the data, sends a PATH_CHALLENGE.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            self.assertEqual(server._max_datagram_size, 1200)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])

            # Client receives PATH_CHALLENGE, sends PATH_RESPONSE.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200])

            # Server receives PATH_RESPONSE, sends a probe, then an ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(
                [(len(data), addr) for data, addr in items],
                [(1452, NEW_CLIENT_ADDR), (32, NEW_CLIENT_ADDR)],
            )

    def test_path_mtu_discovery_probe_lost(self) -> None:
        """
        Check the loss of a probe is neither a congestion event nor a reason to
        retransmit anything, and that a smaller size is tried after three losses
        (RFC 9000 section 14.4, RFC 8899 section 5.1.2).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            congestion_window = client._loss.congestion_window

            # Client sends a probe, which is lost.
            client.enable_path_mtu_discovery()
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1452])
            self.assertAlmostEqual(client.get_timer(), 0.625)
            self.assertEqual(client._loss.bytes_in_flight, 1452)

            # Client's PTO fires, it sends a PING.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])
            self.assertAlmostEqual(client.get_timer(), 1.175)

            # Server receives PING, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)

            # Client receives ACK, which reveals the loss. It sends the second
            # probe, which is lost.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client._loss.bytes_in_flight, 0)
            self.assertGreaterEqual(client._loss.congestion_window, congestion_window)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1452])
            self.assertAlmostEqual(client.get_timer(), 0.9625)

            # Client's PTO fires, it sends a PING.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])

            # Server receives PING, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)

            # Client receives ACK, sends the third probe, which is lost.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1452])

            # Client's PTO fires, it sends a PING.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])

            # Server receives PING, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)

            # Client receives ACK, probes a smaller size.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1400])
            self.assertEqual(client._max_datagram_size, 1200)
            self.assertGreaterEqual(client._loss.congestion_window, congestion_window)

    def test_probe_from_spoofed_address(self) -> None:
        """
        Check the server sends no more than three times the data received from
        a new address when answering a probe, and only probes it once.

        An attacker rewrites the source address of a small probing packet. The
        server's PATH_RESPONSE and PATH_CHALLENGE are padded only up to the
        anti-amplification limit, and a lost PATH_CHALLENGE is not sent again on
        a path which is not the active one.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.watch_timers(server)

            # Client sends a small probe, whose source address is rewritten.
            probe_cid = client._peer_cid_available.pop(0)
            challenge = os.urandom(8)
            client._network_paths[0].local_challenges.append(challenge)
            data = self.probing_datagram(
                client,
                probe_cid,
                QuicFrameType.PATH_CHALLENGE,
                challenge,
                max_total_bytes=60,
            )
            self.assertEqual(len(data), 60)

            # Server receives the probe, sends ACK on the active path and
            # PATH_RESPONSE + PATH_CHALLENGE within the anti-amplification limit.
            now = self.advance_by_tick(now)
            server.receive_datagram(data, SPOOFED_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(
                [(len(data), addr) for data, addr in items],
                [(32, CLIENT_ADDR), (3 * 60, SPOOFED_ADDR)],
            )
            self.assertAlmostEqual(server.get_timer(), 0.6375)
            self.assertSentPackets(server, [0, 0, 2])
            self.assertEqual(server.get_peer_address(), CLIENT_ADDR)
            self.assertEqual(server._peer_cid.sequence_number, 0)

            # Server's PTO fires, it probes the active path only.
            now = self.advance_to_timer(now, server)
            server.handle_timer(now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(
                [(len(data), addr) for data, addr in items], [(29, CLIENT_ADDR)]
            )
            self.assertEqual(len(self.path_challenges(server)), 1)

    def test_probe_without_spare_connection_id(self) -> None:
        """
        Check the server sends nothing on a probed path when the client has not
        provided a spare connection ID for it (RFC 9000 section 9.5).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Server has no spare connection ID.
            server._peer_cid_available.clear()

            # Client probes a new path with a new connection ID.
            probe_cid = client._peer_cid_available.pop(0)
            challenge = os.urandom(8)
            client._network_paths[0].local_challenges.append(challenge)
            data = self.probing_datagram(
                client, probe_cid, QuicFrameType.PATH_CHALLENGE, challenge
            )

            # Server receives the probe, sends ACK on the active path only.
            now = self.advance_by_tick(now)
            server.receive_datagram(data, NEW_CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(
                [(len(data), addr) for data, addr in items], [(32, CLIENT_ADDR)]
            )
            self.assertAlmostEqual(server.get_timer(), 60.4)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])
            self.assertIsNone(server._network_paths[1].peer_cid)
            self.assertEqual(len(server._network_paths[1].remote_challenges), 1)
            self.assertEqual(self.path_challenges(server), [])

    def test_receive_stateless_reset(self) -> None:
        """
        Check the client enters the draining period when it receives a Stateless
        Reset, and sends nothing more (RFC 9000 section 10.3.1).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)
            self.watch_timers(client)

            # Client sends some data.
            client.send_stream_data(0, b"01234567")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])
            self.assertSentPackets(client, [0, 0, 2])

            # Server has lost its state, sends a Stateless Reset.
            now = self.advance_by_tick(now)
            datagram = stateless_reset(server._host_cids[0])

            # Client receives the Stateless Reset, sends nothing.
            now = self.advance_by_tick(now)
            client.receive_datagram(datagram, SERVER_ADDR, now=now)
            self.assertEqual(client._state, QuicConnectionState.DRAINING)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 1.275)
            self.assertEvents(client, [])

            # Client's draining period ends.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertIsNone(client.get_timer())
            self.assertEventsEqual(
                client,
                [
                    events.ConnectionTerminated(
                        error_code=QuicErrorCode.INTERNAL_ERROR,
                        frame_type=QuicFrameType.PADDING,
                        reason_phrase="Stateless reset",
                    )
                ],
            )

    def test_send_fin_without_data_after_full_packet(self) -> None:
        """
        Check a FIN without data which finds the packet full is sent in the
        next packet.
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client opens stream 0 so it is served before stream 4, sends data
            # on stream 4.
            client.send_stream_data(0, b"")
            client.send_stream_data(4, b"hello")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36])
            self.assertAlmostEqual(client.get_timer(), 0.625)
            self.assertSentPackets(client, [0, 0, 2])

            # Server receives stream data, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertEvents(server, [events.StreamDataReceived])
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.4)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])

            # Client receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 60.45)  # idle timeout
            self.assertSentPackets(client, [0, 0, 0])

            # Client fills a packet with data on stream 0, then ends stream 4.
            # The FIN does not fit, it goes in the second packet.
            client.send_stream_data(0, bytes(1200))
            client.send_stream_data(4, b"", end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [1200, 69])
            self.assertAlmostEqual(client.get_timer(), 0.6875)
            self.assertSentPackets(client, [0, 0, 2])

            # Server receives both packets, stream 4 ends, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.receive_datagram(items[1][0], CLIENT_ADDR, now=now)
            self.assertEqual(
                [
                    (event.stream_id, len(event.data), event.end_stream)
                    for event in iter(server.next_event, None)
                    if isinstance(event, events.StreamDataReceived)
                ],
                [(0, 1169, False), (4, 0, True), (0, 31, False)],
            )
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.5)  # idle timeout
            self.assertSentPackets(server, [0, 0, 2])

            # Client receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 60.55)  # idle timeout
            self.assertSentPackets(client, [0, 0, 0])

    def test_send_max_stream_data_lost_after_fin(self) -> None:
        """
        Check a lost MAX_STREAM_DATA is not retransmitted once the stream's
        final size is known, as the peer needs no more credit (RFC 9000 section
        13.3).
        """
        with client_and_server(
            client_options={"max_stream_data": 1000}, handshake=False
        ) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client sends stream data.
            client.send_stream_data(0, b"hello")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36])
            self.assertAlmostEqual(client.get_timer(), 0.625)
            self.assertSentPackets(client, [0, 0, 2])

            # Server receives stream data, sends data past half the client's
            # limit.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertEventsEqual(
                server,
                [
                    events.StreamDataReceived(
                        data=b"hello", end_stream=False, stream_id=0
                    )
                ],
            )
            server.send_stream_data(0, b"Z" * 501)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [537])
            self.assertAlmostEqual(server.get_timer(), 0.6375)
            self.assertSentPackets(server, [0, 0, 1])

            # Client receives stream data, sends MAX_STREAM_DATA, which is lost.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEventsEqual(
                client,
                [
                    events.StreamDataReceived(
                        data=b"Z" * 501, end_stream=False, stream_id=0
                    )
                ],
            )
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36])
            self.assertAlmostEqual(client.get_timer(), 0.6875)
            self.assertSentPackets(client, [0, 0, 1])
            self.assertEqual(client._streams[0].max_stream_data_local, 2501)

            # Server sends FIN.
            server.send_stream_data(0, b"", end_stream=True)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [33])
            self.assertAlmostEqual(server.get_timer(), 0.6875)
            self.assertSentPackets(server, [0, 0, 2])

            # Client receives FIN, sends ACK.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEventsEqual(
                client,
                [events.StreamDataReceived(data=b"", end_stream=True, stream_id=0)],
            )
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 0.6875)
            self.assertSentPackets(client, [0, 0, 2])

            # Server receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(server.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(server.get_timer(), 60.55)  # idle timeout
            self.assertSentPackets(server, [0, 0, 0])

            # Client's PTO fires, it sends a PING rather than MAX_STREAM_DATA.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])
            self.assertAlmostEqual(client.get_timer(), 1.1625)
            self.assertSentPackets(client, [0, 0, 2])

            # Server receives PING, sends ACK. Its limit is unchanged.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.7375)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])
            self.assertEqual(server._streams[0].max_stream_data_remote, 1000)

            # Client receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 60.7875)  # idle timeout
            self.assertSentPackets(client, [0, 0, 0])

    def test_send_reset_stream_at_lost(self) -> None:
        """
        Check lost stream data is only retransmitted up to the reliable size, and
        a lost RESET_STREAM_AT is retransmitted until it is acknowledged
        (draft-ietf-quic-reliable-stream-reset section 5).
        """
        with client_and_server(
            handshake=False, server_options={"reliable_stream_reset": True}
        ) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client sends stream data, which is lost.
            client.send_stream_data(0, b"abcdefgh")
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [39])
            self.assertAlmostEqual(client.get_timer(), 0.625)
            self.assertSentPackets(client, [0, 0, 2])

            # Client sends RESET_STREAM_AT with a reliable size of 3, which is lost.
            now = self.advance_by_tick(now)
            client.reset_stream_at(0, error_code=7, reliable_size=3)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 0.675)
            self.assertSentPackets(client, [0, 0, 3])

            # Client's PTO fires, it only retransmits the first 3 bytes, then
            # RESET_STREAM_AT in the second probe.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [35, 33])
            self.assertAlmostEqual(client.get_timer(), 1.225)
            self.assertSentPackets(client, [0, 0, 3])

            # Server receives the data and RESET_STREAM_AT, sends ACK.
            now = self.advance_by_tick(now)
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            self.assertEventsEqual(
                server,
                [
                    events.StreamDataReceived(
                        data=b"abc", end_stream=False, stream_id=0
                    ),
                    events.StreamReset(error_code=7, stream_id=0),
                ],
            )
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [34])
            self.assertAlmostEqual(server.get_timer(), 60.725)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])

            # Client receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 60.775)  # idle timeout
            self.assertSentPackets(client, [0, 0, 0])
            self.assertTrue(client._streams[0].sender.is_finished)

    def watch_timers(self, *connections: QuicConnection) -> None:
        """
        Register the connections whose timers the advance_* helpers check.
        """
        self._watched_connections = connections

    def test_send_stop_sending_lost_after_discard(self) -> None:
        """
        Check a lost STOP_SENDING is not retransmitted once the stream is
        discarded, as its data was all received (RFC 9000 section 13.3).
        """
        with client_and_server(handshake=False) as (client, server):
            self.watch_timers(client, server)
            now = self.handshake(client, server, now=0.0)

            # Client sends a request.
            client.send_stream_data(0, b"hello", end_stream=True)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [36])
            self.assertAlmostEqual(client.get_timer(), 0.625)
            self.assertSentPackets(client, [0, 0, 2])

            # Server receives the request, sends a response.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            server.send_stream_data(0, b"world", end_stream=True)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [41])
            self.assertAlmostEqual(server.get_timer(), 0.6375)
            self.assertSentPackets(server, [0, 0, 1])

            # Client sends STOP_SENDING, which is lost.
            client.stop_stream(0, QuicErrorCode.NO_ERROR)
            self.assertEqual(datagram_sizes(client.datagrams_to_send(now=now)), [30])
            self.assertAlmostEqual(client.get_timer(), 0.675)
            self.assertSentPackets(client, [0, 0, 3])

            # Client receives the response, sends ACK and discards the stream.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(client.get_timer(), 0.6375)
            self.assertSentPackets(client, [0, 0, 2])
            self.assertNotIn(0, client._streams)

            # Server receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            self.assertEqual(server.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(server.get_timer(), 60.5)  # idle timeout
            self.assertSentPackets(server, [0, 0, 0])

            # Client's PTO fires, it sends a PING rather than STOP_SENDING.
            now = self.advance_to_timer(now, client)
            client.handle_timer(now=now)
            items = client.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [29])
            self.assertAlmostEqual(client.get_timer(), 1.1125)
            self.assertSentPackets(client, [0, 0, 2])

            # Server receives PING, sends ACK.
            now = self.advance_by_tick(now)
            server.receive_datagram(items[0][0], CLIENT_ADDR, now=now)
            items = server.datagrams_to_send(now=now)
            self.assertEqual(datagram_sizes(items), [32])
            self.assertAlmostEqual(server.get_timer(), 60.6875)  # idle timeout
            self.assertSentPackets(server, [0, 0, 1])

            # Client receives ACK, nothing remains in flight.
            now = self.advance_by_tick(now)
            client.receive_datagram(items[0][0], SERVER_ADDR, now=now)
            self.assertEqual(client.datagrams_to_send(now=now), [])
            self.assertAlmostEqual(client.get_timer(), 60.7375)  # idle timeout
            self.assertSentPackets(client, [0, 0, 0])


class QuicConnectionTest(QuicConnectionTestCase):
    def assertCanSendStreamData(
        self, connection: QuicConnection, stream_id: int
    ) -> None:
        """
        Check data can be sent on the stream, and that send_stream_data() agrees,
        as H3 relies on it.
        """
        self.assertTrue(connection.can_send_stream_data(stream_id))
        connection.send_stream_data(stream_id, b"")

    def assertCannotSendStreamData(
        self, connection: QuicConnection, stream_id: int
    ) -> None:
        """
        Check data cannot be sent on the stream, and that send_stream_data()
        agrees, as H3 relies on it.
        """
        self.assertFalse(connection.can_send_stream_data(stream_id))
        with self.assertRaises((StreamStateError, StreamTypeError)):
            connection.send_stream_data(stream_id, b"")

    def check_0rtt_rejected(
        self,
        server_options: dict[str, Any] = {},
        ticket_extensions: Sequence[tls.Extension] | None = None,
        ticket_known: bool = True,
    ) -> None:
        """
        Check that resuming with 0-RTT data has the 0-RTT data rejected, when
        the server's `server_options` differ from those of the connection which
        issued the ticket, or the ticket's stored extensions are replaced with
        `ticket_extensions`. The session is resumed unless `ticket_known` is
        `False`, in which case the server no longer has the ticket.
        """
        options = {"max_datagram_frame_size": 65536, "reliable_stream_reset": True}
        client_ticket, ticket_store = self.create_session_ticket(
            client_options=options, server_options=options
        )

        if ticket_extensions is not None:
            for label, ticket in ticket_store.tickets.items():
                ticket_store.tickets[label] = replace(
                    ticket, other_extensions=list(ticket_extensions)
                )
        if not ticket_known:
            ticket_store.tickets.clear()

        with client_and_server(
            client_options={**options, "session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options={**options, **server_options},
            handshake=False,
        ) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"hello")

            # A full handshake sends the server's certificate.
            self.assertEqual(roundtrip(client, server), (1, 1 if ticket_known else 2))

            # The server cannot decrypt the 0-RTT packet.
            event = server.next_event()
            assert isinstance(event, events.ProtocolNegotiated)
            self.assertIsNone(server.next_event())

            event = client.next_event()
            assert isinstance(event, events.ProtocolNegotiated)
            self.assertEqual(
                client.next_event(),
                events.HandshakeCompleted(
                    alpn_protocol=None,
                    cipher_suite=tls.CipherSuite.TLS_AES_256_GCM_SHA384,
                    early_data_accepted=False,
                    peer_certificates=(
                        [] if ticket_known else [server.configuration.certificate]
                    ),
                    session_resumed=ticket_known,
                ),
            )

    def check_handshake(
        self,
        client: QuicConnection,
        server: QuicConnection,
        alpn_protocol: str | None = None,
        cipher_suite: tls.CipherSuite = tls.CipherSuite.TLS_AES_256_GCM_SHA384,
    ) -> None:
        """
        Check handshake completed, and the client received the server's
        certificates.
        """
        event = client.next_event()
        assert isinstance(event, events.ProtocolNegotiated)
        self.assertEqual(event.alpn_protocol, alpn_protocol)
        event = client.next_event()
        assert isinstance(event, events.HandshakeCompleted)
        self.assertEqual(event.alpn_protocol, alpn_protocol)
        self.assertEqual(event.cipher_suite, cipher_suite)
        self.assertEqual(event.early_data_accepted, False)
        self.assertEqual(
            event.peer_certificates,
            [server.configuration.certificate] + server.configuration.certificate_chain,
        )
        self.assertEqual(event.session_resumed, False)
        for i in range(7):
            self.assertEqual(type(client.next_event()), events.ConnectionIdIssued)
        self.assertIsNone(client.next_event())

        event = server.next_event()
        assert isinstance(event, events.ProtocolNegotiated)
        self.assertEqual(event.alpn_protocol, alpn_protocol)
        event = server.next_event()
        assert isinstance(event, events.HandshakeCompleted)
        self.assertEqual(event.alpn_protocol, alpn_protocol)
        self.assertEqual(event.cipher_suite, cipher_suite)
        self.assertEqual(event.peer_certificates, [])
        for i in range(7):
            self.assertEqual(type(server.next_event()), events.ConnectionIdIssued)
        self.assertIsNone(server.next_event())

    def test_acknowledge_stream_data(self) -> None:
        with client_and_server(
            client_options={"max_data": 1000, "max_stream_data": 1000}
        ) as (client, server):
            client.enable_manual_flow_control()

            # Server sends more data than the client's credit.
            stream_id = server.get_next_available_stream_id()
            server.send_stream_data(stream_id, b"Z" * 3000)
            roundtrip_until_done(server, client)

            # Client does not raise its limits for data it did not acknowledge.
            stream = client._streams[stream_id]
            self.assertEqual(stream.receiver.starting_offset(), 1000)
            self.assertEqual(client._local_max_data.value, 1000)
            self.assertEqual(stream.max_stream_data_local, 1000)

            # Client acknowledges half of the data, which is not enough to raise its
            # limits.
            client.acknowledge_stream_data(stream_id, 500)
            self.assertEqual(roundtrip(client, server), (0, 0))
            self.assertEqual(client._local_max_data.value, 1000)
            self.assertEqual(stream.max_stream_data_local, 1000)

            # Client acknowledges one more byte and raises its limits.
            client.acknowledge_stream_data(stream_id, 1)
            roundtrip_until_done(client, server)
            self.assertEqual(stream.receiver.starting_offset(), 2501)
            self.assertEqual(client._local_max_data.value, 2501)
            self.assertEqual(stream.max_stream_data_local, 2501)

    def test_acknowledge_stream_data_after_reset(self) -> None:
        stream_id = 1
        with client_and_server() as (client, server):
            client.enable_manual_flow_control()

            # Client receives 8 bytes, then a reset with a final size of 16.
            client._handle_stream_frame(
                client_receive_context(client),
                QuicFrameType.STREAM_BASE | 6,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(0)
                    + encode_uint_var(8)
                    + b"01234567"
                ),
            )
            client._handle_reset_stream_frame(
                client_receive_context(client),
                QuicFrameType.RESET_STREAM,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(QuicErrorCode.NO_ERROR)
                    + encode_uint_var(16)
                ),
            )

            # The reset credits the data which was never delivered.
            self.assertEqual(client._local_max_data_consumed, 8)

            # The delivered data is credited once acknowledged.
            client.acknowledge_stream_data(stream_id, 8)
            self.assertEqual(client._local_max_data_consumed, 16)

    def test_acknowledge_stream_data_discarded_stream(self) -> None:
        with client_and_server() as (client, server):
            client.enable_manual_flow_control()

            # Server sends a whole stream, which the client then discards.
            stream_id = server.get_next_available_stream_id(is_unidirectional=True)
            server.send_stream_data(stream_id, b"hello", end_stream=True)
            roundtrip(server, client)
            self.assertNotIn(stream_id, client._streams)
            self.assertEqual(client._local_max_data_consumed, 0)

            # The stream's data still credits the connection once acknowledged.
            client.acknowledge_stream_data(stream_id, 5)
            self.assertEqual(client._local_max_data_consumed, 5)

    def test_acknowledge_stream_data_invalid(self) -> None:
        with client_and_server() as (client, server):
            stream_id = server.get_next_available_stream_id()
            server.send_stream_data(stream_id, b"hello")
            roundtrip(server, client)
            consume_events(client)

            with self.assertRaisesMessage(
                ConnectionStateError,
                "Cannot acknowledge stream data without manual flow control",
            ):
                client.acknowledge_stream_data(stream_id, 5)

            client.enable_manual_flow_control()
            for bad_stream_id in (-1, UINT_VAR_MAX + 1):
                with self.subTest(stream_id=bad_stream_id):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Stream ID must be between 0 and 2^62 - 1"
                    ):
                        client.acknowledge_stream_data(bad_stream_id, 0)
            with self.assertRaisesMessage(OutOfRangeError, "Size must not be negative"):
                client.acknowledge_stream_data(stream_id, -1)
            self.assertEqual(client._local_max_data_consumed, 5)

    def test_can_send_stream_data(self) -> None:
        with client_and_server() as (client, server):
            # Data can be sent on our streams not created yet, but not on the
            # peer's unidirectional streams, nor on streams the peer has not opened.
            self.assertCanSendStreamData(client, 0)
            self.assertCanSendStreamData(client, 2)
            self.assertCannotSendStreamData(client, 3)
            self.assertCannotSendStreamData(client, 1)

            # The client sends data, then ends the stream.
            client.send_stream_data(0, b"hello")
            self.assertCanSendStreamData(client, 0)
            client.send_stream_data(0, b"", end_stream=True)
            self.assertCannotSendStreamData(client, 0)

            # The client resets a stream.
            client.send_stream_data(4, b"hello")
            client.reset_stream(4, QuicErrorCode.NO_ERROR)
            self.assertCannotSendStreamData(client, 4)

            # The client asks the server to stop sending.
            client.send_stream_data(8, b"hello")
            client.stop_stream(8, QuicErrorCode.NO_ERROR)
            roundtrip(client, server)
            self.assertCanSendStreamData(server, 0)
            self.assertCannotSendStreamData(server, 8)

            # The server ends stream 0, then both discard it.
            server.send_stream_data(0, b"world", end_stream=True)
            roundtrip(server, client)
            roundtrip(client, server)
            self.assertNotIn(0, client._streams)
            self.assertNotIn(0, server._streams)
            self.assertCannotSendStreamData(client, 0)
            self.assertCannotSendStreamData(server, 0)

    def test_can_send_stream_data_out_of_range(self) -> None:
        with client_and_server() as (client, server):
            for stream_id in (-4, UINT_VAR_MAX + 1):
                with self.subTest(stream_id=stream_id):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Stream ID must be between 0 and 2^62 - 1"
                    ):
                        client.can_send_stream_data(stream_id)

    def test_close_out_of_range(self) -> None:
        with client_and_server() as (client, server):
            for error_code in (-1, UINT_VAR_MAX + 1):
                with self.subTest(error_code=error_code):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Error code must be between 0 and 2^62 - 1"
                    ):
                        client.close(error_code=error_code)
            for frame_type in (-1, UINT_VAR_MAX + 1):
                with self.subTest(frame_type=frame_type):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Frame type must be between 0 and 2^62 - 1"
                    ):
                        client.close(frame_type=frame_type)
            self.assertIsNone(client._close_event)

            # The largest error code and frame type are sent.
            client.close(error_code=UINT_VAR_MAX, frame_type=UINT_VAR_MAX)
            self.assertEqual(roundtrip(client, server), (1, 0))
            self.assertEqual(
                server._close_event,
                events.ConnectionTerminated(
                    error_code=UINT_VAR_MAX, frame_type=UINT_VAR_MAX, reason_phrase=""
                ),
            )

    def test_close_reason_phrase_not_utf8(self) -> None:
        """
        A reason phrase with a lone surrogate, such as a file name which Python
        could not decode, is refused and the connection can still be closed.
        """
        with client_and_server() as (client, server):
            with self.assertRaisesMessage(
                OutOfRangeError, "Reason phrase cannot be encoded as UTF-8"
            ):
                client.close(reason_phrase="r\udce9sum\udce9")
            self.assertIsNone(client._close_event)

            client.close(reason_phrase="r\u00e9sum\u00e9")
            self.assertEqual(roundtrip(client, server), (1, 0))
            self.assertEqual(
                server._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.NO_ERROR,
                    frame_type=None,
                    reason_phrase="r\u00e9sum\u00e9",
                ),
            )

    def test_close_reason_phrase_too_long(self) -> None:
        """
        A CONNECTION_CLOSE frame cannot be split between packets, so a reason
        phrase which does not fit is shortened (RFC 9000 section 19.19).
        """
        for frame_type, reason_phrase, expected in [
            # The longest reason phrase is sent as is, a longer one is shortened.
            (None, "x" * 1156, "x" * 1156),
            (None, "x" * 1157, "x" * 1153 + "…"),
            (QuicFrameType.ACK, "x" * 1148, "x" * 1148),
            (QuicFrameType.ACK, "x" * 1149, "x" * 1145 + "…"),
            # The limit is in bytes, not in characters.
            (None, "€" * 386, "€" * 384 + "…"),
            (QuicFrameType.ACK, "€" * 383, "€" * 381 + "…"),
        ]:
            with (
                self.subTest(frame_type=frame_type, reason_phrase=reason_phrase),
                client_and_server() as (client, server),
            ):
                server.close(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=frame_type,
                    reason_phrase=reason_phrase,
                )
                self.assertEqual(roundtrip(server, client), (1, 0))
                self.assertEqual(server._state, QuicConnectionState.CLOSING)
                self.assertEqual(
                    client._close_event,
                    events.ConnectionTerminated(
                        error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                        frame_type=frame_type,
                        reason_phrase=expected,
                    ),
                )

                # The server logs the reason phrase it sent.
                assert server.configuration.quic_logger is not None
                log = server.configuration.quic_logger.to_dict()
                self.assertEqual(
                    [
                        frame["reason"]
                        for event in log["traces"][0]["events"]
                        if event["name"] == "quic:packet_sent"
                        for frame in event["data"]["frames"]
                        if frame["frame_type"] == "connection_close"
                    ],
                    [expected],
                )

    def test_close_reason_phrase_too_long_during_handshake(self) -> None:
        """
        Until the handshake is confirmed, the close is sent in several packets
        (RFC 9000 section 10.2.3), each with as much of the reason phrase as fits.
        """
        with client_and_server(handshake=False) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            self.assertEqual(transfer(client, server), 1)

            server.close(
                error_code=QuicErrorCode.INTERNAL_ERROR,
                frame_type=QuicFrameType.PADDING,
                reason_phrase="x" * 2000,
            )
            datagrams = server.datagrams_to_send(now=time.time())
            self.assertEqual(datagram_sizes(datagrams), [1180, 1180, 1180])
            self.assertEqual(server._state, QuicConnectionState.CLOSING)

            # The client can read the INITIAL packet.
            client.receive_datagram(datagrams[0][0], SERVER_ADDR, now=time.time())
            self.assertEqual(
                client._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.INTERNAL_ERROR,
                    frame_type=QuicFrameType.PADDING,
                    reason_phrase="x" * 1128 + "…",
                ),
            )

    def test_connect(self) -> None:
        with client_and_server() as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)

            # check each endpoint has available connection IDs for the peer
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [1, 2, 3, 4, 5, 6, 7]
            )
            self.assertEqual(
                sequence_numbers(server._peer_cid_available), [1, 2, 3, 4, 5, 6, 7]
            )

            # client closes the connection
            client.close()
            self.assertEqual(transfer(client, server), 1)

            # check connection closes on the client side
            client.handle_timer(client.get_timer())
            event = client.next_event()
            assert isinstance(event, events.ConnectionTerminated)
            self.assertEqual(event.error_code, QuicErrorCode.NO_ERROR)
            self.assertEqual(event.frame_type, None)
            self.assertEqual(event.reason_phrase, "")
            self.assertIsNone(client.next_event())

            # check connection closes on the server side
            server.handle_timer(server.get_timer())
            event = server.next_event()
            assert isinstance(event, events.ConnectionTerminated)
            self.assertEqual(event.error_code, QuicErrorCode.NO_ERROR)
            self.assertEqual(event.frame_type, None)
            self.assertEqual(event.reason_phrase, "")
            self.assertIsNone(server.next_event())

            # check client log
            client_log = client.configuration.quic_logger.to_dict()
            self.assertGreater(len(client_log["traces"][0]["events"]), 20)

            # check server log
            server_log = server.configuration.quic_logger.to_dict()
            self.assertGreater(len(server_log["traces"][0]["events"]), 20)

    def test_connect_as_server(self) -> None:
        server = create_standalone_server(self)

        with self.assertRaisesMessage(
            ConnectionStateError,
            "connect() can only be called for clients and a single time",
        ):
            server.connect(CLIENT_ADDR, now=time.time())

    def test_connect_twice(self) -> None:
        client = create_standalone_client(self)

        with self.assertRaisesMessage(
            ConnectionStateError,
            "connect() can only be called for clients and a single time",
        ):
            client.connect(SERVER_ADDR, now=time.time())

    def test_connect_with_alpn(self) -> None:
        with client_and_server(
            client_options={"alpn_protocols": ["h3", "hq-interop"]},
            server_options={"alpn_protocols": ["hq-interop"]},
        ) as (client, server):
            # check handshake completed
            self.check_handshake(
                client=client, server=server, alpn_protocol="hq-interop"
            )

    def test_connect_with_alpn_fail(self) -> None:
        with client_and_server(
            client_options={"alpn_protocols": ["hq-interop"]},
            server_options={"alpn_protocols": ["h3"]},
        ) as (client, server):
            self.assertEqual(
                server._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.CRYPTO_ERROR
                    + tls.AlertDescription.no_application_protocol,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="ClientHello has no common ALPN protocol",
                ),
            )

    def test_connect_with_secrets_log(self) -> None:
        client_log_file = io.StringIO()
        server_log_file = io.StringIO()
        with client_and_server(
            client_options={"secrets_log_file": client_log_file},
            server_options={"secrets_log_file": server_log_file},
        ) as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)

            # check secrets were logged
            client_log = client_log_file.getvalue()
            server_log = server_log_file.getvalue()
            self.assertEqual(client_log, server_log)
            labels = []
            for line in client_log.splitlines():
                labels.append(line.split()[0])
            self.assertEqual(
                labels,
                [
                    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                    "SERVER_TRAFFIC_SECRET_0",
                    "CLIENT_TRAFFIC_SECRET_0",
                ],
            )

    def test_connect_with_session_ticket_from_other_version(self) -> None:
        """
        A client does not use a session ticket from a connection using another
        QUIC version, and performs a full handshake (RFC 9369 section 5).
        """
        for ticket_version, connection_version in [
            (QuicProtocolVersion.VERSION_1, QuicProtocolVersion.VERSION_2),
            (QuicProtocolVersion.VERSION_2, QuicProtocolVersion.VERSION_1),
        ]:
            with self.subTest(ticket_version=ticket_version):
                client_ticket, ticket_store = self.create_session_ticket(
                    client_options={"supported_versions": [ticket_version]}
                )
                with client_and_server(
                    client_options={
                        "session_ticket": client_ticket,
                        "supported_versions": [connection_version],
                    },
                    handshake=False,
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                ) as (client, server):
                    with self.assertLogs("quic", level="INFO") as cm:
                        client.connect(SERVER_ADDR, now=time.time())
                    self.assertIn(
                        "Ignoring the session ticket as it was issued for protocol "
                        f"version {pretty_protocol_version(ticket_version)}",
                        "\n".join(cm.output),
                    )
                    roundtrip_until_done(client, server)

                    # The server sends its certificate, so the session is not
                    # resumed, and the ticket was never offered.
                    self.check_handshake(client=client, server=server)
                    self.assertEqual(client._version, connection_version)
                    self.assertEqual(len(ticket_store.tickets), 1)

    def test_connect_with_session_ticket_without_early_data(self) -> None:
        """
        A session ticket which does not allow 0-RTT data resumes the session.
        """
        client_ticket, ticket_store = self.create_session_ticket()
        for label, ticket in ticket_store.tickets.items():
            ticket_store.tickets[label] = replace(ticket, max_early_data_size=None)

        with client_and_server(
            client_options={
                "session_ticket": replace(client_ticket, max_early_data_size=None)
            },
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
        ) as (client, server):
            self.assertTrue(client.tls.session_resumed)
            self.assertFalse(client.tls.early_data_accepted)

    def test_connect_with_session_ticket_without_version_information(self) -> None:
        """
        A client treats a session ticket whose server sent no version information
        as one from a QUIC version 1 connection, as servers which support version
        2 must send it (RFC 9369 section 4).
        """
        for connection_version, session_resumed in [
            (QuicProtocolVersion.VERSION_1, True),
            (QuicProtocolVersion.VERSION_2, False),
        ]:
            with self.subTest(connection_version=connection_version):
                client_ticket, ticket_store = self.create_session_ticket()
                parameters = replace(
                    get_transport_parameters(client_ticket.other_extensions),
                    version_information=None,
                )
                with client_and_server(
                    client_options={
                        "session_ticket": replace(
                            client_ticket,
                            other_extensions=transport_parameters_extensions(
                                parameters
                            ),
                        ),
                        "supported_versions": [connection_version],
                    },
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                ) as (client, server):
                    completed = [
                        event
                        for event in iter(client.next_event, None)
                        if isinstance(event, events.HandshakeCompleted)
                    ]
                    self.assertEqual(len(completed), 1)
                    self.assertEqual(completed[0].session_resumed, session_resumed)

                    # The server only looks up the ticket if the client offers it.
                    self.assertEqual(
                        len(ticket_store.tickets), 0 if session_resumed else 1
                    )

    def test_connect_with_cert_chain(self) -> None:
        with client_and_server(server_certfile=SERVER_CERTFILE_WITH_CHAIN) as (
            client,
            server,
        ):
            # check handshake completed
            self.check_handshake(client=client, server=server)

    def test_connect_with_cipher_suite_aes128(self) -> None:
        with client_and_server(
            client_options={"cipher_suites": [tls.CipherSuite.TLS_AES_128_GCM_SHA256]}
        ) as (client, server):
            # check handshake completed
            self.check_handshake(
                client=client,
                server=server,
                cipher_suite=tls.CipherSuite.TLS_AES_128_GCM_SHA256,
            )

    def test_connect_with_cipher_suite_aes256(self) -> None:
        with client_and_server(
            client_options={"cipher_suites": [tls.CipherSuite.TLS_AES_256_GCM_SHA384]}
        ) as (client, server):
            # check handshake completed
            self.check_handshake(
                client=client,
                server=server,
                cipher_suite=tls.CipherSuite.TLS_AES_256_GCM_SHA384,
            )

    @skipIf("chacha20" in SKIP_TESTS, "Skipping chacha20 tests")
    def test_connect_with_cipher_suite_chacha20(self) -> None:
        with client_and_server(
            client_options={
                "cipher_suites": [tls.CipherSuite.TLS_CHACHA20_POLY1305_SHA256]
            }
        ) as (client, server):
            # check handshake completed
            self.check_handshake(
                client=client,
                server=server,
                cipher_suite=tls.CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
            )

    def test_connect_with_custom_packet_size(self) -> None:
        """
        Check that the size of the initial QUIC packet corresponds to the
        packet size configuration.
        """

        client_configuration = QuicConfiguration(is_client=True, max_datagram_size=1480)
        client_configuration.load_verify_locations(cafile=SERVER_CACERTFILE)

        client = QuicConnection(configuration=client_configuration)
        disable_x25519mlkem768(client)

        now = 0.0
        client.connect(SERVER_ADDR, now=now)
        items = client.datagrams_to_send(now=now)
        self.assertEqual(datagram_sizes(items), [1480])

    def test_connect_with_large_packet_size(self) -> None:
        """
        Check that packets larger than 1500 bytes can be exchanged.
        """
        with client_and_server(
            client_options={"max_datagram_size": 3000},
            server_options={"max_datagram_size": 3000},
        ) as (client, server):
            self.check_handshake(client=client, server=server)

            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, bytes(2500), end_stream=True)
            items = client.datagrams_to_send(now=time.time())
            self.assertEqual(datagram_sizes(items), [2531])

            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=time.time())
            event = server.next_event()
            assert isinstance(event, events.StreamDataReceived)
            self.assertEqual(event.data, bytes(2500))
            self.assertTrue(event.end_stream)

    def test_connect_with_hello_retry_and_different_transport_parameters(
        self,
    ) -> None:
        """
        The ClientHello after a HelloRetryRequest must have the same transport
        parameters as the first one (RFC 9846 section 4.2.2).
        """
        with self._connect_with_hello_retry_request(
            other_extensions=[(tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS, b"")]
        ) as (client, server, hello_retry_request):
            self.assertEqual(
                server._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.TRANSPORT_PARAMETER_ERROR,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="ClientHello has different transport parameters",
                ),
            )

    def test_connect_with_legacy_session_id(self) -> None:
        def patch_with(legacy_session_id: bytes) -> Callable[[QuicConnection], None]:
            def patch(client: QuicConnection) -> None:
                """
                Patch client's TLS initialization to send a legacy_session_id.
                """
                real_initialize = client._initialize

                def patched_initialize(peer_cid: bytes) -> None:
                    real_initialize(peer_cid)
                    client.tls.legacy_session_id = legacy_session_id

                client._initialize = patched_initialize  # type: ignore[method-assign]

            return patch

        with client_and_server(client_patch=patch_with(bytes(32))) as (client, server):
            self.assertEqual(
                server._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="ClientHello has a non-empty legacy_session_id",
                ),
            )

        with client_and_server(client_patch=patch_with(bytes(33))) as (client, server):
            self.assertEqual(
                server._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.CRYPTO_ERROR
                    + tls.AlertDescription.decode_error,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="legacy_session_id is too long",
                ),
            )

    def test_init_with_invalid_arguments(self) -> None:
        def server_configuration(**kwargs: Any) -> QuicConfiguration:
            configuration = QuicConfiguration(is_client=False, **kwargs)
            load_cert_chain(configuration, SERVER_CERTFILE, SERVER_KEYFILE)
            return configuration

        cases: list[tuple[QuicConfiguration, dict[str, Any], str]] = [
            (
                QuicConfiguration(is_client=True, max_datagram_size=1000),
                {},
                "The smallest allowed maximum datagram size is 1200 bytes",
            ),
            (
                QuicConfiguration(is_client=True),
                {"original_destination_connection_id": bytes(8)},
                "Cannot set original_destination_connection_id for a client",
            ),
            (
                QuicConfiguration(is_client=True),
                {"retry_source_connection_id": bytes(8)},
                "Cannot set retry_source_connection_id for a client",
            ),
            (
                server_configuration(),
                {
                    "original_destination_connection_id": bytes(8),
                    "token_handler": lambda token: None,
                },
                "Cannot set `token_handler` for a server",
            ),
            (
                server_configuration(token=b"token"),
                {"original_destination_connection_id": bytes(8)},
                "Cannot set `configuration.token` for a server",
            ),
            (
                QuicConfiguration(is_client=False),
                {"original_destination_connection_id": bytes(8)},
                "SSL certificate is required for a server",
            ),
            (
                QuicConfiguration(
                    is_client=False, certificate=server_configuration().certificate
                ),
                {"original_destination_connection_id": bytes(8)},
                "SSL private key is required for a server",
            ),
            (
                server_configuration(),
                {},
                "original_destination_connection_id is required for a server",
            ),
        ]
        for configuration, kwargs, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesMessage(ConnectionConfigurationError, message):
                    QuicConnection(configuration=configuration, **kwargs)

    def test_init_with_invalid_idle_timeout(self) -> None:
        # The last value is 2^62 - 1 milliseconds, which rounds up to 2^62 as a float.
        for idle_timeout in (-1, 0, 0.0009, math.nan, math.inf, UINT_VAR_MAX / 1000):
            with self.subTest(idle_timeout=idle_timeout):
                with self.assertRaisesMessage(
                    ConnectionConfigurationError,
                    "The idle timeout must be between 0.001 and 4611686018427387 "
                    "seconds",
                ):
                    QuicConnection(
                        configuration=QuicConfiguration(
                            is_client=True, idle_timeout=idle_timeout
                        )
                    )

    def test_init_with_smallest_and_largest_idle_timeout(self) -> None:
        for idle_timeout, advertised in (
            (0.001, 1),
            (4611686018427387.0, 4611686018427386880),
        ):
            with self.subTest(idle_timeout=idle_timeout):
                with client_and_server(
                    client_options={"idle_timeout": idle_timeout}
                ) as (client, server):
                    self.assertEqual(
                        server._remote_max_idle_timeout, advertised / 1000.0
                    )

    def test_initial_that_is_too_small(self) -> None:
        """
        Check that a too-small initial datagram from the client is dropped by the
        server.
        """
        client = create_standalone_client(self)
        server = create_standalone_server(
            self,
            original_destination_connection_id=client.original_destination_connection_id,
        )

        builder = QuicPacketBuilder(
            host_cid=client._peer_cid.cid,
            is_client=False,
            max_datagram_size=1000,  # too small!
            peer_cid=client.host_cid,
            version=client._version,
        )
        crypto = CryptoPair()
        crypto.setup_initial(
            client._peer_cid.cid, is_client=False, version=client._version
        )
        builder.start_packet(QuicPacketType.INITIAL, crypto)
        buf = builder.start_frame(QuicFrameType.PADDING)
        buf.push_bytes(bytes(builder.remaining_flight_space))

        with self.assertPacketsDropped(server, ["invalid"]):
            for datagram in builder.flush()[0]:
                server.receive_datagram(datagram, SERVER_ADDR, now=time.time())

    def test_connect_with_no_transport_parameters(self) -> None:
        def patch(client: QuicConnection) -> None:
            """
            Patch client's TLS initialization to clear TLS extensions.
            """
            real_initialize = client._initialize

            def patched_initialize(peer_cid: bytes) -> None:
                real_initialize(peer_cid)
                client.tls.handshake_extensions = []

            client._initialize = patched_initialize  # type: ignore[method-assign]

        with client_and_server(client_patch=patch) as (client, server):
            self.assertEqual(
                server._close_event.reason_phrase,
                "No QUIC transport parameters received",
            )

    def test_connect_with_compatible_version_negotiation_1(self) -> None:
        """
        The client only supports version 1.

        The server sets the Negotiated Version to version 1.
        """
        with client_and_server(
            client_options={
                "supported_versions": [QuicProtocolVersion.VERSION_1],
            },
        ) as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)
            self.assertEqual(client._version, QuicProtocolVersion.VERSION_1)
            self.assertEqual(server._version, QuicProtocolVersion.VERSION_1)

    def test_connect_with_compatible_version_negotiation_1_to_2(self) -> None:
        """
        The client originally connects using version 1 but prefers version 2.

        The server sets the Negotiated Version to version 2.
        """
        with client_and_server(
            client_options={
                "original_version": QuicProtocolVersion.VERSION_1,
                "supported_versions": [
                    QuicProtocolVersion.VERSION_2,
                    QuicProtocolVersion.VERSION_1,
                ],
            },
        ) as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)
            self.assertEqual(client._version, QuicProtocolVersion.VERSION_2)
            self.assertEqual(server._version, QuicProtocolVersion.VERSION_2)

    def test_connect_with_compatible_version_negotiation_1_to_2_after_retry(
        self,
    ) -> None:
        """
        The client originally connects using version 1 but prefers version 2,
        and the server sends a Retry before setting the Negotiated Version to
        version 2.

        The client's version 2 Initial keys use the Retry's Source Connection ID.
        """
        retry_source_cid = bytes.fromhex("85abb547bf28be97")
        with client_and_server(
            client_options={
                "original_version": QuicProtocolVersion.VERSION_1,
                "supported_versions": [
                    QuicProtocolVersion.VERSION_2,
                    QuicProtocolVersion.VERSION_1,
                ],
            },
            handshake=False,
            server_kwargs={"retry_source_connection_id": retry_source_cid},
        ) as (client, server):
            # Client sends INITIAL in version 1, server sends a Retry.
            client.connect(SERVER_ADDR, now=time.time())
            self.assertEqual(drop(client), 1)
            client.receive_datagram(
                encode_quic_retry(
                    version=QuicProtocolVersion.VERSION_1,
                    source_cid=retry_source_cid,
                    destination_cid=client.host_cid,
                    original_destination_cid=client.original_destination_connection_id,
                    retry_token=bytes(16),
                ),
                SERVER_ADDR,
                now=time.time(),
            )

            # The handshake completes in version 2.
            roundtrip_until_done(client, server)
            self.check_handshake(client=client, server=server)
            self.assertEqual(client._version, QuicProtocolVersion.VERSION_2)
            self.assertEqual(server._version, QuicProtocolVersion.VERSION_2)

    @contextlib.contextmanager
    def _connect_with_hello_retry_request(
        self, **second_client_hello_changes: Any
    ) -> Iterator[tuple[QuicConnection, QuicConnection, list[bytes]]]:
        """
        Connect a client which originally uses version 1 but prefers version 2,
        to a server which asks for another key share with a HelloRetryRequest.

        Yield the client, the server and the datagrams which carry the
        HelloRetryRequest, once the server has handled the second ClientHello.
        """

        client_hellos: list[tls.ClientHello] = []
        real_push_client_hello = tls.push_client_hello

        def push_client_hello(buf: BufferWriter, hello: tls.ClientHello) -> None:
            """
            Only send the client's first key share, which is X25519.
            """
            hello = replace(hello, key_share=hello.key_share[:1])
            client_hellos.append(hello)
            real_push_client_hello(buf, hello)

        with client_and_server(
            client_options={
                "original_version": QuicProtocolVersion.VERSION_1,
                "supported_versions": [
                    QuicProtocolVersion.VERSION_2,
                    QuicProtocolVersion.VERSION_1,
                ],
            },
            handshake=False,
            server_patch=only_support_secp256r1,
        ) as (client, server):
            # Client sends INITIAL.
            now = 0.0
            with patch("aioquic.tls.push_client_hello", push_client_hello):
                client.connect(SERVER_ADDR, now=now)
            for data, addr in client.datagrams_to_send(now=now):
                server.receive_datagram(data, CLIENT_ADDR, now=now)

            # Server sends a HelloRetryRequest.
            hello_retry_request = [
                data for data, addr in server.datagrams_to_send(now=now)
            ]
            self.assertEqual(server.tls.state, tls.State.SERVER_EXPECT_CLIENT_HELLO)

            # The client cannot answer a HelloRetryRequest yet, so send its second
            # ClientHello, with the requested key share, directly. It still uses
            # version 1, which the server must accept (RFC 9369 section 4.1).
            buf = BufferWriter()
            tls.push_client_hello(
                buf,
                replace(
                    client_hellos[0],
                    key_share=[
                        client.tls._key_exchanges[tls.Group.SECP256R1].key_share
                    ],
                    **second_client_hello_changes,
                ),
            )
            client._crypto_streams[tls.Epoch.INITIAL].sender.write(bytes(buf))
            for data, addr in client.datagrams_to_send(now=now):
                server.receive_datagram(data, CLIENT_ADDR, now=now)

            yield client, server, hello_retry_request

    def test_connect_with_compatible_version_negotiation_1_to_2_and_hello_retry(
        self,
    ) -> None:
        """
        The client originally connects using version 1 but prefers version 2,
        and the server asks for another key share with a HelloRetryRequest.

        The server sets the Negotiated Version to version 2 before it sends the
        HelloRetryRequest, as it sends all CRYPTO data in the Negotiated Version
        (RFC 9369 section 4.1).
        """
        with self._connect_with_hello_retry_request() as (
            client,
            server,
            hello_retry_request,
        ):
            self.assertEqual(
                [
                    pull_quic_header(Buffer(data=data), host_cid_length=8).version
                    for data in hello_retry_request
                ],
                [QuicProtocolVersion.VERSION_2],
            )

            # Server sends its ServerHello in version 2.
            self.assertEqual(server.tls.state, tls.State.SERVER_EXPECT_FINISHED)
            self.assertEqual(server._version, QuicProtocolVersion.VERSION_2)
            for data, addr in server.datagrams_to_send(now=0.0):
                self.assertEqual(
                    pull_quic_header(Buffer(data=data), host_cid_length=8).version,
                    QuicProtocolVersion.VERSION_2,
                )

    def test_connect_with_compatible_version_negotiation_1_to_2_and_client_retry(
        self,
    ) -> None:
        """
        The client originally connects using version 1 but prefers version 2,
        and answers the server's HelloRetryRequest, which is in version 2.

        The client sends its second ClientHello in version 1, and only switches
        to version 2 with the ServerHello.
        """

        def versions(items: list[tuple[bytes, NetworkAddress]]) -> list[int]:
            return [
                pull_quic_header(Buffer(data=data), host_cid_length=8).version
                for data, addr in items
            ]

        with client_and_server(
            client_options={
                "original_version": QuicProtocolVersion.VERSION_1,
                "supported_versions": [
                    QuicProtocolVersion.VERSION_2,
                    QuicProtocolVersion.VERSION_1,
                ],
            },
            handshake=False,
            server_patch=only_support_secp256r1,
        ) as (client, server):
            # Client sends a ClientHello with only its X25519 key share.
            now = time.time()
            with send_first_key_share_only():
                client.connect(SERVER_ADDR, now=now)
            for data, addr in client.datagrams_to_send(now=now):
                server.receive_datagram(data, CLIENT_ADDR, now=now)

            # Server sends a HelloRetryRequest in version 2.
            items = server.datagrams_to_send(now=now)
            self.assertEqual(versions(items), [QuicProtocolVersion.VERSION_2])
            for data, addr in items:
                client.receive_datagram(data, SERVER_ADDR, now=now)
            self.assertTrue(client.tls.hello_retry_requested)

            # Client sends its second ClientHello in version 1.
            items = client.datagrams_to_send(now=now)
            self.assertEqual(versions(items), [QuicProtocolVersion.VERSION_1])
            for data, addr in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)

            # The handshake completes in version 2.
            roundtrip_until_done(server, client)
            self.check_handshake(client=client, server=server)
            self.assertEqual(client._version, QuicProtocolVersion.VERSION_2)
            self.assertEqual(server._version, QuicProtocolVersion.VERSION_2)

    def test_connect_with_compatible_version_negotiation_2(self) -> None:
        """
        The client only supports version 2.

        The server sets the Negotiated Version to version 2.
        """
        with client_and_server(
            client_options={
                "supported_versions": [QuicProtocolVersion.VERSION_2],
            },
        ) as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)
            self.assertEqual(client._version, QuicProtocolVersion.VERSION_2)
            self.assertEqual(server._version, QuicProtocolVersion.VERSION_2)

    def test_connect_with_compatible_version_negotiation_2_to_1(self) -> None:
        """
        The client originally connects using version 2 but prefers version 1.

        The server sets the Negotiated Version to version 1.
        """
        with client_and_server(
            client_options={
                "original_version": QuicProtocolVersion.VERSION_2,
                "supported_versions": [
                    QuicProtocolVersion.VERSION_1,
                    QuicProtocolVersion.VERSION_2,
                ],
            },
        ) as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)
            self.assertEqual(client._version, QuicProtocolVersion.VERSION_1)
            self.assertEqual(server._version, QuicProtocolVersion.VERSION_1)

    def test_connect_with_compatible_version_negotiation_and_session_ticket(
        self,
    ) -> None:
        """
        The client originally connects using one version, with a session ticket
        from a connection using that version and 0-RTT data, but prefers the other
        version.

        The server sets the Negotiated Version to the other version, so it rejects
        the ticket (RFC 9369 section 5). The session is not resumed, and the 0-RTT
        data is sent again in 1-RTT packets.
        """
        for original_version, negotiated_version in [
            (QuicProtocolVersion.VERSION_1, QuicProtocolVersion.VERSION_2),
            (QuicProtocolVersion.VERSION_2, QuicProtocolVersion.VERSION_1),
        ]:
            with self.subTest(original_version=original_version):
                client_ticket, ticket_store = self.create_session_ticket(
                    client_options={"supported_versions": [original_version]}
                )
                with client_and_server(
                    client_options={
                        "original_version": original_version,
                        "session_ticket": client_ticket,
                        "supported_versions": [negotiated_version, original_version],
                    },
                    handshake=False,
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                ) as (client, server):
                    client.connect(SERVER_ADDR, now=time.time())
                    stream_id = client.get_next_available_stream_id()
                    client.send_stream_data(stream_id, b"hello")
                    self.assertTrue(client._cryptos[tls.Epoch.ZERO_RTT].send.is_valid())

                    with self.assertLogs("quic", level="INFO") as cm:
                        roundtrip_until_done(client, server)
                    self.assertIn(
                        "Ignoring the session ticket as it was issued for protocol "
                        f"version {pretty_protocol_version(original_version)}",
                        "\n".join(cm.output),
                    )

                    self.assertEqual(client._version, negotiated_version)
                    self.assertEqual(server._version, negotiated_version)
                    self.assertFalse(client.tls.session_resumed)
                    self.assertEqual(
                        [
                            event.data
                            for event in iter(server.next_event, None)
                            if isinstance(event, events.StreamDataReceived)
                        ],
                        [b"hello"],
                    )

    def test_connect_with_quantum_readiness(self) -> None:
        with client_and_server(client_options={"quantum_readiness_test": True}) as (
            client,
            server,
        ):
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"hello")

            self.assertEqual(roundtrip(client, server), (1, 1))

            received = None
            while True:
                event = server.next_event()
                if isinstance(event, events.StreamDataReceived):
                    received = event.data
                elif event is None:
                    break

            self.assertEqual(received, b"hello")

    @skipIf(not default_backend().mlkem_supported(), "ML-KEM is not supported")
    def test_connect_with_x25519mlkem768(self) -> None:
        def patch(client: QuicConnection) -> None:
            """
            Patch client's TLS initialization to only offer X25519MLKEM768, whose
            key share makes the ClientHello span two Initial packets.
            """
            real_initialize = client._initialize

            def patched_initialize(peer_cid: bytes) -> None:
                real_initialize(peer_cid)
                client.tls._supported_groups = [tls.Group.X25519MLKEM768]

            client._initialize = patched_initialize  # type: ignore[method-assign]

        with client_and_server(client_patch=patch) as (client, server):
            self.assertEqual(client.tls.state, tls.State.CLIENT_POST_HANDSHAKE)
            self.assertEqual(server.tls.state, tls.State.SERVER_POST_HANDSHAKE)

    def test_connect_with_0rtt(self) -> None:
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            handshake=False,
        ) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"hello")

            self.assertEqual(roundtrip(client, server), (1, 1))

            event = server.next_event()
            assert isinstance(event, events.ProtocolNegotiated)

            event = server.next_event()
            assert isinstance(event, events.StreamDataReceived)
            self.assertEqual(event.data, b"hello")

    def test_connect_with_0rtt_and_hello_retry_request(self) -> None:
        """
        A HelloRetryRequest rejects 0-RTT (RFC 9001 section 4.6.2), so the client
        stops sending 0-RTT packets, and its data is sent again in 1-RTT ones.
        """
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_patch=only_support_secp256r1,
            handshake=False,
        ) as (client, server):
            # Client sends a ClientHello with only its X25519 key share, and 0-RTT
            # data.
            with send_first_key_share_only():
                client.connect(SERVER_ADDR, now=time.time())
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"hello")
            self.assertTrue(client._cryptos[tls.Epoch.ZERO_RTT].send.is_valid())

            # Server asks for a SECP256R1 key share, client stops sending 0-RTT.
            roundtrip(client, server)
            self.assertTrue(client.tls.hello_retry_requested)
            self.assertFalse(client._cryptos[tls.Epoch.ZERO_RTT].send.is_valid())

            # The handshake resumes the session, and the data arrives.
            roundtrip_until_done(client, server)
            self.assertEqual(client.tls.state, tls.State.CLIENT_POST_HANDSHAKE)
            self.assertTrue(client.tls.session_resumed)
            self.assertEqual(
                [
                    event.data
                    for event in iter(server.next_event, None)
                    if isinstance(event, events.StreamDataReceived)
                ],
                [b"hello"],
            )

    def test_connect_with_0rtt_and_raised_limits(self) -> None:
        """
        A client keeps the session ticket's limits for its 0-RTT packets, and only
        uses the server's raised limits once it has 1-RTT keys (RFC 9000 section
        7.4.1).
        """
        client_ticket, ticket_store = self.create_session_ticket(
            server_options={"max_data": 65536}
        )

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options={"max_data": 131072},
            handshake=False,
        ) as (client, server):
            # Record the client's limit when it gets its 1-RTT receive key, after
            # it has handled EncryptedExtensions.
            limits: list[int] = []
            update_traffic_key = client._update_traffic_key

            def record_limit(
                direction: tls.Direction,
                epoch: tls.Epoch,
                cipher_suite: tls.CipherSuite,
                secret: bytes,
            ) -> None:
                if direction == tls.Direction.DECRYPT and epoch == tls.Epoch.ONE_RTT:
                    limits.append(client._remote_max_data)
                update_traffic_key(direction, epoch, cipher_suite, secret)

            with patch.object(client, "_update_traffic_key", side_effect=record_limit):
                client.connect(SERVER_ADDR, now=time.time())
                client.send_stream_data(0, b"hello")
                self.assertEqual(roundtrip(client, server), (1, 1))

            self.assertEqual(limits, [65536])
            self.assertEqual(client._remote_max_data, 131072)
            self.assertEqual(
                [
                    event.early_data_accepted
                    for event in iter(client.next_event, None)
                    if isinstance(event, events.HandshakeCompleted)
                ],
                [True],
            )

    def test_connect_with_0rtt_and_raised_max_streams(self) -> None:
        """
        A stream which a client opened beyond the session ticket's stream limit is
        sent once it has 1-RTT keys, with the server's raised limits.
        """
        client_ticket, ticket_store = self.create_session_ticket(
            server_options={"max_stream_data": 1024}
        )

        def raise_max_streams_bidi(server: QuicConnection) -> None:
            server._local_max_streams_bidi.sent = 129
            server._local_max_streams_bidi.value = 129

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options={"max_stream_data": 65536},
            server_patch=raise_max_streams_bidi,
            handshake=False,
        ) as (client, server):
            # The client opens one stream more than the session ticket allows.
            client.connect(SERVER_ADDR, now=time.time())
            for i in range(128):
                client.send_stream_data(i * 4, b"x")
            client.send_stream_data(128 * 4, bytes(4096), end_stream=True)
            self.assertTrue(client._streams[128 * 4].is_blocked)
            roundtrip_until_done(client, server)

            received: Counter[int] = Counter()
            for event in iter(server.next_event, None):
                if isinstance(event, events.StreamDataReceived):
                    received[event.stream_id] += len(event.data)
            self.assertEqual(received[128 * 4], 4096)

    def test_connect_with_0rtt_and_raised_stream_data_limits(self) -> None:
        """
        Streams which a client opened for 0-RTT data can send up to the server's
        raised limits once it has 1-RTT keys (RFC 9000 section 7.4.1).
        """
        client_ticket, ticket_store = self.create_session_ticket(
            server_options={"max_stream_data": 1024}
        )

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options={"max_stream_data": 65536},
            handshake=False,
        ) as (client, server):
            # The client sends more than the session ticket allows, on a
            # bidirectional and on a unidirectional stream.
            client.connect(SERVER_ADDR, now=time.time())
            for stream_id in [0, 2]:
                client.send_stream_data(stream_id, bytes(4096), end_stream=True)
            roundtrip_until_done(client, server)

            received: Counter[int] = Counter()
            for event in iter(server.next_event, None):
                if isinstance(event, events.StreamDataReceived):
                    received[event.stream_id] += len(event.data)
            self.assertEqual(received, {0: 4096, 2: 4096})

    def test_connect_with_0rtt_and_version_negotiation_lowered_limits(self) -> None:
        """
        A client which cannot use its session ticket after a Version Negotiation
        packet sends its 0-RTT data again within the server's limits.
        """
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options={
                "max_stream_data": 1000,
                "supported_versions": [QuicProtocolVersion.VERSION_2],
            },
            handshake=False,
        ) as (client, server):
            # The client sends 0-RTT data, and receives a Version Negotiation packet.
            now = time.time()
            client.connect(SERVER_ADDR, now=now)
            client.send_stream_data(0, bytes(1500), end_stream=True)
            client.datagrams_to_send(now=now)
            client.receive_datagram(
                encode_quic_version_negotiation(
                    source_cid=client._peer_cid.cid,
                    destination_cid=client.host_cid,
                    supported_versions=[QuicProtocolVersion.VERSION_2],
                ),
                SERVER_ADDR,
                now=now,
            )

            roundtrip_until_done(client, server)
            self.assertEqual(
                sum(
                    len(event.data)
                    for event in iter(server.next_event, None)
                    if isinstance(event, events.StreamDataReceived)
                ),
                1500,
            )

    def test_connect_with_0rtt_and_version_negotiation_other_alpn(self) -> None:
        """
        A client does not send its 0-RTT data again after a Version Negotiation
        packet if the server selects another application protocol than the session
        ticket's (RFC 9846 section 4.3.10).
        """
        client_ticket, _ = self.create_session_ticket(
            client_options={"alpn_protocols": ["h3"]},
            server_options={"alpn_protocols": ["h3"]},
        )

        with client_and_server(
            client_options={
                "alpn_protocols": ["h3", "doq"],
                "session_ticket": client_ticket,
            },
            server_options={
                "alpn_protocols": ["doq"],
                "supported_versions": [QuicProtocolVersion.VERSION_2],
            },
            handshake=False,
        ) as (client, server):
            # The client sends 0-RTT data, and receives a Version Negotiation packet.
            now = time.time()
            client.connect(SERVER_ADDR, now=now)
            client.send_stream_data(0, b"hello")
            client.datagrams_to_send(now=now)
            client.receive_datagram(
                encode_quic_version_negotiation(
                    source_cid=client._peer_cid.cid,
                    destination_cid=client.host_cid,
                    supported_versions=[QuicProtocolVersion.VERSION_2],
                ),
                SERVER_ADDR,
                now=now,
            )

            roundtrip_until_done(client, server)
            assert server._close_event is not None
            self.assertEqual(
                server._close_event.error_code, QuicErrorCode.APPLICATION_ERROR
            )

    def test_connect_with_0rtt_bad_max_early_data(self) -> None:
        client_ticket = None
        ticket_store = SessionTicketStore()

        def patch(server: QuicConnection) -> None:
            """
            Patch server's TLS initialization to set an invalid
            max_early_data value.
            """
            real_initialize = server._initialize

            def patched_initialize(peer_cid: bytes) -> None:
                real_initialize(peer_cid)
                server.tls._max_early_data = 12345

            server._initialize = patched_initialize  # type: ignore[method-assign]

        def save_session_ticket(ticket: tls.SessionTicket) -> None:
            nonlocal client_ticket
            client_ticket = ticket

        with client_and_server(
            client_kwargs={"session_ticket_handler": save_session_ticket},
            server_kwargs={"session_ticket_handler": ticket_store.add},
            server_patch=patch,
        ) as (client, server):
            # The client rejects the session ticket.
            self.assertEqual(
                client._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="Invalid max_early_data value 12345",
                ),
            )

    def test_connect_with_0rtt_client_invalid_ticket_parameters(self) -> None:
        """
        A client whose session ticket has an invalid max_early_data_size, or
        transport parameters it cannot read, resumes the session without sending
        0-RTT data, as doing so requires a max_early_data_size of 0xffffffff
        (RFC 9001 section 4.6.1) and remembering the server's transport
        parameters (RFC 9000 section 7.4.1).
        """
        cases: list[tuple[str, dict[str, Any]]] = [
            ("invalid max_early_data_size", {"max_early_data_size": 12345}),
            ("missing parameters", {"other_extensions": []}),
            (
                "malformed parameters",
                {
                    "other_extensions": [
                        (tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS, b"0")
                    ]
                },
            ),
        ]
        for name, ticket_changes in cases:
            with self.subTest(name=name):
                client_ticket, ticket_store = self.create_session_ticket()
                with client_and_server(
                    client_options={
                        "session_ticket": replace(client_ticket, **ticket_changes)
                    },
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                    handshake=False,
                ) as (client, server):
                    with self.assertLogs("quic", level="INFO") as cm:
                        client.connect(SERVER_ADDR, now=time.time())
                    self.assertIn(
                        "Not sending 0-RTT data as the ticket's 0-RTT parameters "
                        "are invalid",
                        "\n".join(cm.output),
                    )
                    self.assertFalse(
                        client._cryptos[tls.Epoch.ZERO_RTT].send.is_valid()
                    )

                    # None of the server's transport parameters was restored.
                    self.assertEqual(client._remote_max_data, 0)
                    stream_id = client.get_next_available_stream_id()
                    client.send_stream_data(stream_id, b"hello")

                    # The server resumes the session, so it does not send its
                    # certificate.
                    self.assertEqual(roundtrip(client, server), (1, 1))
                    event = client.next_event()
                    assert isinstance(event, events.ProtocolNegotiated)
                    self.assertEqual(
                        client.next_event(),
                        events.HandshakeCompleted(
                            alpn_protocol=None,
                            cipher_suite=tls.CipherSuite.TLS_AES_256_GCM_SHA384,
                            early_data_accepted=False,
                            peer_certificates=[],
                            session_resumed=True,
                        ),
                    )

                    # The data is sent in 1-RTT packets.
                    event = server.next_event()
                    assert isinstance(event, events.ProtocolNegotiated)
                    self.assertIsNone(server.next_event())
                    self.assertEqual(roundtrip(client, server), (1, 1))
                    self.assertEqual(
                        server.next_event(),
                        events.HandshakeCompleted(
                            alpn_protocol=None,
                            cipher_suite=tls.CipherSuite.TLS_AES_256_GCM_SHA384,
                            early_data_accepted=False,
                            peer_certificates=[],
                            session_resumed=True,
                        ),
                    )
                    self.assertEqual(
                        server.next_event(),
                        events.StreamDataReceived(
                            data=b"hello", end_stream=False, stream_id=stream_id
                        ),
                    )

    def test_connect_with_0rtt_client_other_alpn(self) -> None:
        """
        A client does not send 0-RTT data if it no longer offers the session ticket's
        application protocol, or if the ticket does not tell it, as for tickets from
        before aioquic stored it (RFC 9846 section 4.3.10).
        """
        options = {"alpn_protocols": ["doq"]}
        for alpn_protocol in ["h3", None]:
            client_ticket, ticket_store = self.create_session_ticket(
                client_options=options, server_options=options
            )
            with (
                self.subTest(alpn_protocol=alpn_protocol),
                client_and_server(
                    client_options={
                        **options,
                        "session_ticket": replace(
                            client_ticket, alpn_protocol=alpn_protocol
                        ),
                    },
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                    server_options=options,
                    handshake=False,
                ) as (client, server),
            ):
                client.connect(SERVER_ADDR, now=time.time())
                client.send_stream_data(0, b"hello")
                self.assertFalse(client._cryptos[tls.Epoch.ZERO_RTT].send.is_valid())
                roundtrip_until_done(client, server)

                # The session is resumed, and the data is sent in 1-RTT packets.
                self.assertTrue(client.tls.session_resumed)
                self.assertEqual(
                    [
                        event.data
                        for event in iter(server.next_event, None)
                        if isinstance(event, events.StreamDataReceived)
                    ],
                    [b"hello"],
                )

    def test_connect_with_0rtt_invalid_ticket_parameters(self) -> None:
        """
        A server which cannot read the transport parameters stored in the session
        ticket resumes the session but rejects 0-RTT data, as it cannot tell whether
        the limits the client remembers are still supported (RFC 9000 section 7.4.1).
        """
        for name, ticket_extensions in [
            ("missing", []),
            ("malformed", [(tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS, b"0")]),
        ]:
            with self.subTest(name=name):
                self.check_0rtt_rejected(ticket_extensions=ticket_extensions)

    def test_connect_with_0rtt_lowered_limits(self) -> None:
        """
        A server whose limits are lower than those stored in the session ticket,
        or which no longer supports an extension, resumes the session but rejects
        0-RTT data (RFC 9000 section 7.4.1, RFC 9221 section 3,
        draft-ietf-quic-reliable-stream-reset section 3).
        """
        for name, value in [
            ("max_data", 65536),
            ("max_datagram_frame_size", None),
            ("max_stream_data", 65536),
            ("reliable_stream_reset", False),
        ]:
            with self.subTest(name=name):
                self.check_0rtt_rejected(server_options={name: value})

    def test_connect_with_0rtt_rejected_and_lowered_limits(self) -> None:
        """
        A client whose 0-RTT data is rejected sends it again within the server's
        limits, which may be lower than what it sent in 0-RTT packets (RFC 9001
        section 4.6.2).
        """

        def lower_max_streams(server: QuicConnection) -> None:
            for limit in [
                server._local_max_streams_bidi,
                server._local_max_streams_uni,
            ]:
                limit.sent = limit.value = 1

        cases: list[tuple[str, dict[str, Any]]] = [
            ("max_data", {"server_options": {"max_data": 1000}}),
            ("max_stream_data", {"server_options": {"max_stream_data": 1000}}),
            ("max_streams", {"server_patch": lower_max_streams}),
        ]
        stream_ids = [0, 2, 4, 6]
        for name, options in cases:
            client_ticket, ticket_store = self.create_session_ticket()
            with (
                self.subTest(name=name),
                client_and_server(
                    client_options={"session_ticket": client_ticket},
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                    handshake=False,
                    **options,
                ) as (client, server),
            ):
                client.connect(SERVER_ADDR, now=time.time())
                for stream_id in stream_ids:
                    client.send_stream_data(stream_id, bytes(1500), end_stream=True)

                # Once the server ends stream 0, it allows stream 4 if it did not.
                received: Counter[int] = Counter()
                roundtrip_until_done(client, server)
                server.send_stream_data(0, b"", end_stream=True)
                roundtrip_until_done(server, client)
                for event in iter(server.next_event, None):
                    if isinstance(event, events.StreamDataReceived):
                        received[event.stream_id] += len(event.data)
                self.assertEqual(received, dict.fromkeys(stream_ids, 1500))
                self.assertEqual(client._remote_max_data_used, 6000)

    def test_connect_with_0rtt_rejected_and_omitted_limits(self) -> None:
        """
        A limit which the server omits when it rejects 0-RTT has its default value
        (RFC 9000 section 18.2), whatever the session ticket's limit.
        """
        client_ticket, ticket_store = self.create_session_ticket()

        def omit_limits(server: QuicConnection) -> None:
            real_serialize = server._serialize_transport_parameters

            def patched_serialize() -> bytes:
                with (
                    patch.object(server, "_local_active_connection_id_limit", None),
                    patch.object(server._local_max_streams_uni, "value", None),
                ):
                    return real_serialize()

            server._serialize_transport_parameters = (  # type: ignore[method-assign]
                patched_serialize
            )

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_patch=omit_limits,
            handshake=False,
        ) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            client.send_stream_data(2, b"hello")
            roundtrip(client, server)
            self.assertTrue(client._handshake_complete)
            self.assertTrue(client._streams[2].is_blocked)
            self.assertEqual(len(client._host_cids), 2)

            # The client tells the server that it wants to open the stream.
            client.datagrams_to_send(now=time.time())
            log = client.configuration.quic_logger.to_dict()
            self.assertEqual(
                [
                    (frame["stream_type"], frame["limit"])
                    for event in log["traces"][0]["events"]
                    if event["name"] == "quic:packet_sent"
                    for frame in event["data"]["frames"]
                    if frame["frame_type"] == "streams_blocked"
                ],
                [("unidirectional", 0)],
            )

    def test_connect_with_0rtt_rejected_and_other_alpn(self) -> None:
        """
        A server rejects 0-RTT data if it selects another application protocol than
        the session ticket's. The client must not send the data again, so it closes
        the connection if it sent any (RFC 9846 section 4.3.10).
        """
        for data in [b"", b"hello"]:
            client_ticket, ticket_store = self.create_session_ticket(
                client_options={"alpn_protocols": ["h3"]},
                server_options={"alpn_protocols": ["h3"]},
            )
            self.assertEqual(client_ticket.alpn_protocol, "h3")

            with (
                self.subTest(data=data),
                client_and_server(
                    client_options={
                        "alpn_protocols": ["h3", "doq"],
                        "session_ticket": client_ticket,
                    },
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                    server_options={"alpn_protocols": ["doq"]},
                    handshake=False,
                ) as (client, server),
            ):
                client.connect(SERVER_ADDR, now=time.time())
                self.assertTrue(client._cryptos[tls.Epoch.ZERO_RTT].send.is_valid())
                if data:
                    client.send_stream_data(0, data)
                roundtrip_until_done(client, server)

                self.assertTrue(server.tls.session_resumed)
                self.assertFalse(server.tls.early_data_accepted)
                if data:
                    closed = events.ConnectionTerminated(
                        error_code=QuicErrorCode.APPLICATION_ERROR,
                        frame_type=QuicFrameType.CRYPTO,
                        reason_phrase="0-RTT data was sent for another ALPN protocol",
                    )
                    self.assertEqual(client._close_event, closed)
                    self.assertEqual(server._close_event, closed)
                else:
                    self.assertTrue(client._handshake_complete)
                    self.assertIsNone(client._close_event)

    def test_connect_with_0rtt_rejected_and_reset_stream(self) -> None:
        """
        A client whose 0-RTT data is rejected resets a stream with a final size of
        zero, as the server received none of its data.
        """
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options={"max_stream_data": 1000},
            handshake=False,
        ) as (client, server):
            # The client sends data, then a RESET_STREAM, in 0-RTT packets.
            now = time.time()
            client.connect(SERVER_ADDR, now=now)
            client.send_stream_data(0, bytes(1500))
            items = client.datagrams_to_send(now=now)
            client.reset_stream(0, error_code=QuicErrorCode.NO_ERROR)
            items += client.datagrams_to_send(now=now)
            self.assertSentPackets(client, [1, 0, 3])
            for data, _ in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)

            roundtrip_until_done(server, client)
            self.assertEqual(
                [
                    event
                    for event in iter(server.next_event, None)
                    if isinstance(
                        event, (events.StreamDataReceived, events.StreamReset)
                    )
                ],
                [events.StreamReset(error_code=QuicErrorCode.NO_ERROR, stream_id=0)],
            )
            self.assertEqual(server._streams[0].receiver.highest_offset, 0)

    def test_connect_with_0rtt_unknown_ticket(self) -> None:
        """
        A server which no longer has the session ticket falls back to a full
        handshake, so 0-RTT data is rejected (RFC 9846 section 4.3.10).
        """
        self.check_0rtt_rejected(ticket_known=False)

    def test_change_connection_id(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [1, 2, 3, 4, 5, 6, 7]
            )

            # the client changes connection ID
            client.change_connection_id()
            self.assertEqual(transfer(client, server), 1)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [2, 3, 4, 5, 6, 7]
            )

            # the server provides a new connection ID
            self.assertEqual(transfer(server, client), 1)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [2, 3, 4, 5, 6, 7, 8]
            )

    def test_change_connection_id_resets_spin_bit(self) -> None:
        with client_and_server() as (client, server):
            client._spin_bit = True
            client.send_ping(1)
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertTrue(get_spin_bit(datagrams[0][0][0]))

            # The spin value is reset when the client changes connection ID.
            client.change_connection_id()
            client.send_ping(2)
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertFalse(get_spin_bit(datagrams[0][0][0]))

    def test_change_connection_id_retransmit_new_connection_id(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [1, 2, 3, 4, 5, 6, 7]
            )

            # the client changes connection ID
            client.change_connection_id()
            self.assertEqual(transfer(client, server), 1)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [2, 3, 4, 5, 6, 7]
            )

            # the server provides a new connection ID, NEW_CONNECTION_ID is lost
            self.assertEqual(drop(server), 1)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [2, 3, 4, 5, 6, 7]
            )

            # NEW_CONNECTION_ID is retransmitted
            server._on_new_connection_id_delivery(
                QuicDeliveryState.LOST, server._host_cids[-1]
            )
            self.assertEqual(transfer(server, client), 1)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [2, 3, 4, 5, 6, 7, 8]
            )

    def test_change_connection_id_retransmit_retire_connection_id(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [1, 2, 3, 4, 5, 6, 7]
            )

            # the client changes connection ID, RETIRE_CONNECTION_ID is lost
            client.change_connection_id()
            self.assertEqual(drop(client), 1)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [2, 3, 4, 5, 6, 7]
            )

            # RETIRE_CONNECTION_ID is retransmitted
            client._on_retire_connection_id_delivery(QuicDeliveryState.LOST, 0)
            self.assertEqual(transfer(client, server), 1)

            # the server provides a new connection ID
            self.assertEqual(transfer(server, client), 1)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [2, 3, 4, 5, 6, 7, 8]
            )

    def test_get_next_available_stream_id(self) -> None:
        with client_and_server() as (client, server):
            # client
            stream_id = client.get_next_available_stream_id()
            self.assertEqual(stream_id, 0)
            client.send_stream_data(stream_id, b"hello")

            stream_id = client.get_next_available_stream_id()
            self.assertEqual(stream_id, 4)
            client.send_stream_data(stream_id, b"hello")

            stream_id = client.get_next_available_stream_id(is_unidirectional=True)
            self.assertEqual(stream_id, 2)
            client.send_stream_data(stream_id, b"hello")

            stream_id = client.get_next_available_stream_id(is_unidirectional=True)
            self.assertEqual(stream_id, 6)
            client.send_stream_data(stream_id, b"hello")

            # server
            stream_id = server.get_next_available_stream_id()
            self.assertEqual(stream_id, 1)
            server.send_stream_data(stream_id, b"hello")

            stream_id = server.get_next_available_stream_id()
            self.assertEqual(stream_id, 5)
            server.send_stream_data(stream_id, b"hello")

            stream_id = server.get_next_available_stream_id(is_unidirectional=True)
            self.assertEqual(stream_id, 3)
            server.send_stream_data(stream_id, b"hello")

            stream_id = server.get_next_available_stream_id(is_unidirectional=True)
            self.assertEqual(stream_id, 7)
            server.send_stream_data(stream_id, b"hello")

    def test_get_peer_address(self) -> None:
        # The address is unknown before the first datagram.
        client = QuicConnection(configuration=QuicConfiguration(is_client=True))
        self.assertIsNone(client.get_peer_address())
        server = create_standalone_server(self)
        self.assertIsNone(server.get_peer_address())

        with client_and_server() as (client, server):
            self.assertEqual(client.get_peer_address(), SERVER_ADDR)
            self.assertEqual(server.get_peer_address(), CLIENT_ADDR)

            # The address is kept after the connection is terminated.
            client.close()
            self.assertEqual(transfer(client, server), 1)
            client.handle_timer(client.get_timer())
            server.handle_timer(server.get_timer())
            self.assertEqual(client._state, QuicConnectionState.TERMINATED)
            self.assertEqual(server._state, QuicConnectionState.TERMINATED)
            self.assertEqual(client.get_peer_address(), SERVER_ADDR)
            self.assertEqual(server.get_peer_address(), CLIENT_ADDR)

    def test_datagram_frame(self) -> None:
        with client_and_server(
            client_options={"max_datagram_frame_size": 65536},
            server_options={"max_datagram_frame_size": 65536},
        ) as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server, alpn_protocol=None)

            # send datagram
            client.send_datagram_frame(b"hello")
            self.assertEqual(transfer(client, server), 1)

            event = server.next_event()
            assert isinstance(event, events.DatagramFrameReceived)
            self.assertEqual(event.data, b"hello")

    def test_datagram_frame_2(self) -> None:
        # payload which fills a packet with the longest connection ID
        payload = b"Z" * 1158

        with client_and_server(
            client_options={"max_datagram_frame_size": 65536},
            server_options={"max_datagram_frame_size": 65536},
        ) as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server, alpn_protocol=None)

            # queue 20 datagrams
            for i in range(20):
                client.send_datagram_frame(payload)

            # client can only 11 datagrams are sent due to congestion control
            self.assertEqual(transfer(client, server), 11)
            for i in range(11):
                event = server.next_event()
                assert isinstance(event, events.DatagramFrameReceived)
                self.assertEqual(event.data, payload)

            # server sends ACK
            self.assertEqual(transfer(server, client), 1)

            # client sends remaining datagrams
            self.assertEqual(transfer(client, server), 9)
            for i in range(9):
                event = server.next_event()
                assert isinstance(event, events.DatagramFrameReceived)
                self.assertEqual(event.data, payload)

    def test_datagram_frame_capacity(self) -> None:
        """
        The capacity is the largest payload which fits both the peer's
        max_datagram_frame_size and a single packet with the longest connection
        ID (RFC 9221 sections 3 and 5). A payload of that size reaches the peer.
        """
        for server_options, capacity in [
            ({}, None),
            ({"max_datagram_frame_size": 0}, None),
            ({"max_datagram_frame_size": 1}, None),
            ({"max_datagram_frame_size": 2}, 0),
            ({"max_datagram_frame_size": 65}, 63),
            ({"max_datagram_frame_size": 66}, 63),
            ({"max_datagram_frame_size": 65535}, 1158),
            ({"connection_id_length": 4, "max_datagram_frame_size": 65535}, 1158),
            ({"connection_id_length": 20, "max_datagram_frame_size": 65535}, 1158),
        ]:
            with (
                self.subTest(**server_options),
                client_and_server(
                    client_options={"max_datagram_frame_size": 65535},
                    server_options=server_options,
                ) as (client, server),
            ):
                self.assertEqual(client.get_datagram_frame_capacity(), capacity)
                if capacity is not None:
                    consume_events(server)
                    client.send_datagram_frame(bytes(capacity))
                    self.assertEqual(transfer(client, server), 1)
                    self.assertEventsEqual(
                        server, [events.DatagramFrameReceived(data=bytes(capacity))]
                    )

    def test_datagram_frame_capacity_before_handshake(self) -> None:
        """
        Before the handshake, the capacity is only known from the peer's limit
        stored in a session ticket (RFC 9221 section 3).
        """
        server_options = {"max_datagram_frame_size": 100}
        client_ticket, ticket_store = self.create_session_ticket(
            server_options=server_options
        )

        for client_options, capacity in [
            ({}, None),
            ({"session_ticket": client_ticket}, 97),
        ]:
            with (
                self.subTest(session_ticket="session_ticket" in client_options),
                client_and_server(
                    client_options=client_options,
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                    server_options=server_options,
                    handshake=False,
                ) as (client, server),
            ):
                self.assertIsNone(client.get_datagram_frame_capacity())
                client.connect(SERVER_ADDR, now=time.time())
                self.assertEqual(client.get_datagram_frame_capacity(), capacity)

    def test_datagram_frame_not_supported(self) -> None:
        """
        A datagram cannot be sent unless the peer advertised a limit which fits
        a DATAGRAM frame (RFC 9221 section 3).
        """
        # The server did not advertise support, or a limit too small for any frame.
        for server_options in [
            {},
            {"max_datagram_frame_size": 0},
            {"max_datagram_frame_size": 1},
        ]:
            with (
                self.subTest(**server_options),
                client_and_server(server_options=server_options) as (client, server),
            ):
                with self.assertRaisesMessage(
                    ConnectionStateError,
                    "Cannot send a datagram unless the peer accepts datagrams",
                ):
                    client.send_datagram_frame(b"")
                self.assertEqual(transfer(client, server), 0)

        # The client does not know the server's limit yet, before or after it
        # starts the handshake.
        with client_and_server(
            server_options={"max_datagram_frame_size": 65536}, handshake=False
        ) as (client, server):
            with self.assertRaisesMessage(
                ConnectionStateError,
                "Cannot send a datagram unless the peer accepts datagrams",
            ):
                client.send_datagram_frame(b"hello")
            client.connect(SERVER_ADDR, now=time.time())
            with self.assertRaisesMessage(
                ConnectionStateError,
                "Cannot send a datagram unless the peer accepts datagrams",
            ):
                client.send_datagram_frame(b"hello")

    def test_datagram_frame_too_large(self) -> None:
        """
        A datagram must fit both the peer's max_datagram_frame_size (RFC 9221
        section 3) and a single packet (RFC 9221 section 5).
        """
        for max_datagram_frame_size, capacity in [(100, 97), (65536, 1158)]:
            with (
                self.subTest(max_datagram_frame_size=max_datagram_frame_size),
                client_and_server(
                    server_options={"max_datagram_frame_size": max_datagram_frame_size}
                ) as (client, server),
            ):
                with self.assertRaisesMessage(
                    DatagramFrameCapacityError,
                    f"Datagram of {capacity + 1} bytes exceeds the capacity of "
                    f"{capacity} bytes",
                ):
                    client.send_datagram_frame(bytes(capacity + 1))
                self.assertEqual(transfer(client, server), 0)

    def test_datagram_frame_with_0rtt(self) -> None:
        """
        The client remembers the server's limit from the session ticket, so it
        can send a datagram in 0-RTT (RFC 9221 section 3).
        """
        server_options = {"max_datagram_frame_size": 65536}
        client_ticket, ticket_store = self.create_session_ticket(
            server_options=server_options
        )

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
            server_options=server_options,
            handshake=False,
        ) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            client.send_datagram_frame(b"hello")

            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertEventsEqual(
                server,
                [
                    events.ProtocolNegotiated(alpn_protocol=None),
                    events.DatagramFrameReceived(data=b"hello"),
                ],
            )

    def test_datagram_frame_with_0rtt_rejected(self) -> None:
        """
        A server which rejects 0-RTT data can lower the limit stored in the
        session ticket (RFC 9221 section 3), so datagrams still queued when the
        handshake completes are dropped if they no longer fit.
        """
        for max_datagram_frame_size, received in [
            (100, [events.DatagramFrameReceived(data=bytes(50))]),
            (None, []),
        ]:
            client_ticket, ticket_store = self.create_session_ticket(
                server_options={"max_datagram_frame_size": 65536}
            )
            with (
                self.subTest(max_datagram_frame_size=max_datagram_frame_size),
                client_and_server(
                    client_options={"session_ticket": client_ticket},
                    server_kwargs={"session_ticket_fetcher": ticket_store.pop},
                    server_options={"max_datagram_frame_size": max_datagram_frame_size},
                    handshake=False,
                ) as (client, server),
            ):
                # A datagram filling a 1-RTT packet does not fit a 0-RTT packet,
                # which has a longer header, so it and the next one stay queued.
                client.connect(SERVER_ADDR, now=time.time())
                client.send_datagram_frame(bytes(1158))
                client.send_datagram_frame(bytes(50))

                roundtrip_until_done(client, server)
                self.assertEqual(client._state, QuicConnectionState.CONNECTED)
                self.assertEqual(
                    [
                        event
                        for event in iter(server.next_event, None)
                        if isinstance(event, events.DatagramFrameReceived)
                    ],
                    received,
                )

    def test_decryption_error(self) -> None:
        with client_and_server() as (client, server):
            # mess with encryption key
            server._cryptos[tls.Epoch.ONE_RTT].send.setup(
                cipher_suite=tls.CipherSuite.TLS_AES_128_GCM_SHA256,
                secret=bytes(48),
                version=server._version,
            )

            # server sends close
            server.close(error_code=QuicErrorCode.NO_ERROR)
            for data, addr in server.datagrams_to_send(now=time.time()):
                client.receive_datagram(data, SERVER_ADDR, now=time.time())

    def test_tls_error(self) -> None:
        def patch(client: QuicConnection) -> None:
            """
            Patch the client's TLS initialization to send invalid TLS version.
            """
            real_initialize = client._initialize

            def patched_initialize(peer_cid: bytes) -> None:
                real_initialize(peer_cid)
                client.tls._supported_versions = [tls.TLS_VERSION_1_2]

            client._initialize = patched_initialize  # type: ignore[method-assign]

        # handshake fails
        with client_and_server(client_patch=patch) as (client, server):
            timer_at = server.get_timer()
            server.handle_timer(timer_at)

            event = server.next_event()
            assert isinstance(event, events.ConnectionTerminated)
            self.assertEqual(event.error_code, 326)
            self.assertEqual(event.frame_type, QuicFrameType.CRYPTO)
            self.assertEqual(
                event.reason_phrase, "ClientHello has no supported protocol version"
            )

    def test_receive_datagram_different_source_cid(self) -> None:
        client = create_standalone_client(self)
        crypto = CryptoPair()
        crypto.setup_initial(
            client._peer_cid.cid, is_client=False, version=client._version
        )

        def send_initial(source_cid: bytes, packet_number: int) -> None:
            builder = QuicPacketBuilder(
                host_cid=source_cid,
                is_client=False,
                max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
                packet_number=packet_number,
                peer_cid=client.host_cid,
                version=client._version,
            )
            builder.start_packet(QuicPacketType.INITIAL, crypto)
            buf = builder.start_frame(QuicFrameType.PADDING)
            buf.push_bytes(bytes(builder.remaining_flight_space))
            for datagram in builder.flush()[0]:
                client.receive_datagram(datagram, SERVER_ADDR, now=time.time())

        # The first valid INITIAL packet sets the server's Source Connection ID.
        send_initial(source_cid=bytes(8), packet_number=0)
        self.assertEqual(client._remote_initial_source_connection_id, bytes(8))

        # A packet with a different Source Connection ID is discarded.
        with self.assertPacketsDropped(client, ["invalid"]):
            send_initial(source_cid=bytes([1] * 8), packet_number=1)
        self.assertFalse(1 in client._spaces[tls.Epoch.INITIAL].received_packets)

    def test_receive_datagram_duplicate(self) -> None:
        with client_and_server() as (client, server):
            while server.next_event() is not None:
                pass

            # client sends some data
            client.send_stream_data(0, b"01234567")
            datagrams = [
                data for data, addr in client.datagrams_to_send(now=time.time())
            ]
            for data in datagrams:
                server.receive_datagram(data, CLIENT_ADDR, now=time.time())
            self.assertEqual(type(server.next_event()), events.StreamDataReceived)
            self.assertIsNone(server.next_event())

            # the same datagrams are replayed
            with self.assertPacketsDropped(server, ["duplicate"] * len(datagrams)):
                for data in datagrams:
                    server.receive_datagram(data, CLIENT_ADDR, now=time.time())

            # the duplicates are discarded
            self.assertIsNone(server.next_event())

    def test_receive_datagram_first_not_initial(self) -> None:
        now = 0.0
        server = create_standalone_server(self)

        # Server receives a 1-RTT packet before any INITIAL packet.
        datagram = bytes([0x40]) + server.host_cid + bytes(40)
        with self.assertPacketsDropped(server, ["key_unavailable"]):
            server.receive_datagram(datagram, CLIENT_ADDR, now=now)

        # Server has no network path, so it has nothing to send.
        self.assertEqual(server.datagrams_to_send(now=now), [])

        # Server is closed, the connection is terminated without a closing period.
        server.close(error_code=QuicErrorCode.INTERNAL_ERROR)
        self.assertEqual(server.datagrams_to_send(now=now), [])
        self.assertEqual(
            server.next_event(),
            events.ConnectionTerminated(
                error_code=QuicErrorCode.INTERNAL_ERROR,
                frame_type=None,
                reason_phrase="",
            ),
        )
        self.assertEqual(server._state, QuicConnectionState.TERMINATED)

    def test_receive_datagram_garbage(self) -> None:
        client = create_standalone_client(self)

        datagram = bytes.fromhex("c00000000080")
        client.receive_datagram(datagram, SERVER_ADDR, now=time.time())

    def test_receive_datagram_padding(self) -> None:
        with client_and_server(handshake=False) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            [(datagram, _)] = client.datagrams_to_send(now=time.time())

            # The client pads its INITIAL datagram with zeros after the packet.
            header = pull_quic_header(Buffer(data=datagram))
            padding = datagram[header.packet_length :]
            self.assertGreater(len(padding), 0)
            self.assertEqual(padding, bytes(len(padding)))

            # The padding is not reported as a dropped packet.
            with self.assertPacketsDropped(server, []):
                server.receive_datagram(datagram, CLIENT_ADDR, now=time.time())
            self.assertEqual(server._state, QuicConnectionState.CONNECTED)

    def test_receive_datagram_padding_not_zero(self) -> None:
        with client_and_server(handshake=False) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            [(datagram, _)] = client.datagrams_to_send(now=time.time())

            # Trailing bytes which are not all zeros are reported as dropped.
            with self.assertPacketsDropped(server, ["invalid"]):
                server.receive_datagram(
                    datagram[:-1] + b"\x01", CLIENT_ADDR, now=time.time()
                )
            self.assertEqual(server._state, QuicConnectionState.CONNECTED)

    def test_receive_datagram_reserved_bits_non_zero(self) -> None:
        client = create_standalone_client(self)

        builder = QuicPacketBuilder(
            host_cid=client._peer_cid.cid,
            is_client=False,
            max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
            peer_cid=client.host_cid,
            version=client._version,
        )
        crypto = CryptoPair()
        crypto.setup_initial(
            client._peer_cid.cid, is_client=False, version=client._version
        )
        encrypt_packet_real = crypto.encrypt_packet

        def encrypt_packet(
            plain_header: bytes, plain_payload: bytes, packet_number: int
        ) -> bytes:
            # mess with reserved bits
            plain_header = bytes([plain_header[0] | 0x0C]) + plain_header[1:]
            return encrypt_packet_real(plain_header, plain_payload, packet_number)

        crypto.encrypt_packet = encrypt_packet  # type: ignore[method-assign]

        builder.start_packet(QuicPacketType.INITIAL, crypto)
        buf = builder.start_frame(QuicFrameType.PADDING)
        buf.push_bytes(bytes(builder.remaining_flight_space))

        for datagram in builder.flush()[0]:
            client.receive_datagram(datagram, SERVER_ADDR, now=time.time())
        self.assertEqual(drop(client), 1)
        self.assertEqual(
            client._close_event,
            events.ConnectionTerminated(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=QuicFrameType.PADDING,
                reason_phrase="Reserved bits must be zero",
            ),
        )

    def test_receive_datagram_retired_connection_id(self) -> None:
        """
        A server drops 1-RTT packets sent to a connection ID the client retired
        (RFC 9000 section 5.1.2).
        """
        with client_and_server() as (client, server):
            retired_cid = server.host_cid

            # The client sends a PING, which is delayed.
            client.send_ping(1)
            delayed = [data for data, addr in client.datagrams_to_send(now=time.time())]
            self.assertEqual(len(delayed), 1)

            # The client changes connection ID and retires the old one.
            client.change_connection_id()
            client.send_ping(2)
            self.assertEqual(transfer(client, server), 1)
            self.assertNotEqual(server.host_cid, retired_cid)
            self.assertNotIn(retired_cid, [c.cid for c in server._host_cids])
            current_cid = server.host_cid
            self.assertEqual(transfer(server, client), 1)

            # The delayed PING arrives on the retired connection ID and is dropped.
            with self.assertPacketsDropped(server, ["connection_unknown"]):
                server.receive_datagram(delayed[0], CLIENT_ADDR, now=time.time())
            self.assertEqual(server.host_cid, current_cid)
            self.assertEqual(drop(server), 0)

    def test_receive_datagram_stateless_reset(self) -> None:
        """
        Any datagram ending in the token is a Stateless Reset, whatever comes
        before it (RFC 9000 section 10.3).
        """
        for name, header in [
            ("unknown connection ID", b"\x40" + bytes(8)),
            ("known connection ID", None),
            ("fixed bit is zero", b"\x00" + bytes(8)),
            ("long header", b"\xc0\x1a\x2a\x3a\x4a" + bytes(2)),
        ]:
            with (
                self.subTest(name=name),
                client_and_server() as (client, server),
            ):
                if header is None:
                    header = b"\x40" + client.host_cid
                with self.assertPacketsDropped(client, []):
                    client.receive_datagram(
                        stateless_reset(server._host_cids[0], header=header),
                        SERVER_ADDR,
                        now=time.time(),
                    )
                self.assertEqual(client._state, QuicConnectionState.DRAINING)

    def test_receive_datagram_stateless_reset_after_close(self) -> None:
        """
        A Stateless Reset prevents sending a CONNECTION_CLOSE, but the application
        is still told about its own reason for closing.
        """
        with client_and_server() as (client, server):
            consume_events(client)
            client.close(reason_phrase="Goodbye")
            client.receive_datagram(
                stateless_reset(server._host_cids[0]), SERVER_ADDR, now=time.time()
            )
            self.assertEqual(drop(client), 0)

            client.handle_timer(now=client.get_timer())
            self.assertEventsEqual(
                client,
                [
                    events.ConnectionTerminated(
                        error_code=QuicErrorCode.NO_ERROR,
                        frame_type=None,
                        reason_phrase="Goodbye",
                    )
                ],
            )

    def test_receive_datagram_stateless_reset_as_server(self) -> None:
        """
        A server knows the tokens of the connection IDs which the client issued in
        NEW_CONNECTION_ID frames.
        """
        with client_and_server() as (client, server):
            server.change_connection_id()
            self.assertEqual(server._peer_cid.sequence_number, 1)
            server.receive_datagram(
                stateless_reset(client._host_cids[1]), CLIENT_ADDR, now=time.time()
            )
            self.assertEqual(server._state, QuicConnectionState.DRAINING)

    def test_receive_datagram_stateless_reset_connection_id_not_in_use(self) -> None:
        """
        The tokens of connection IDs which are unused or retired must not be
        checked (RFC 9000 section 10.3.1).
        """
        with client_and_server() as (client, server):
            retired, current, unused = server._host_cids[:3]
            client.change_connection_id()
            self.assertEqual(client._peer_cid.cid, current.cid)

            for connection_id in (retired, unused):
                with self.assertPacketsDropped(client, ["connection_unknown"]):
                    client.receive_datagram(
                        stateless_reset(connection_id), SERVER_ADDR, now=time.time()
                    )
                self.assertEqual(client._state, QuicConnectionState.CONNECTED)

            client.receive_datagram(
                stateless_reset(current), SERVER_ADDR, now=time.time()
            )
            self.assertEqual(client._state, QuicConnectionState.DRAINING)

    def test_receive_datagram_stateless_reset_preferred_address(self) -> None:
        """
        A token is only valid for the server address to which the client sent using
        its connection ID (RFC 9000 section 10.3.1).
        """
        with client_and_server(
            handshake=False, server_patch=advertise_preferred_address
        ) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            while not client._handshake_confirmed:
                roundtrip(client, server)
            original, preferred = server._host_cids[:2]

            # The client probes the preferred address.
            client.datagrams_to_send(now=time.time())
            self.assertEqual(client._network_paths[1].addr, SERVER_PREFERRED_ADDR)

            for connection_id, addr in (
                (original, SERVER_PREFERRED_ADDR),
                (preferred, SERVER_ADDR),
            ):
                client.receive_datagram(
                    stateless_reset(connection_id), addr, now=time.time()
                )
                self.assertEqual(client._state, QuicConnectionState.CONNECTED)

            client.receive_datagram(
                stateless_reset(preferred), SERVER_PREFERRED_ADDR, now=time.time()
            )
            self.assertEqual(client._state, QuicConnectionState.DRAINING)

    def test_receive_datagram_stateless_reset_unknown_token(self) -> None:
        """
        An empty datagram is not a Stateless Reset when the server's token is not
        known yet.
        """
        client = create_standalone_client(self)
        self.assertEqual(client._peer_cid.stateless_reset_token, b"")

        client.receive_datagram(b"", SERVER_ADDR, now=time.time())
        self.assertEqual(client._state, QuicConnectionState.FIRSTFLIGHT)

    def test_receive_datagram_unknown_server_address(self) -> None:
        with client_and_server() as (client, server):
            while client.next_event() is not None:
                pass

            # The server sends some data.
            server.send_stream_data(3, b"01234567")
            datagrams = [
                data for data, addr in server.datagrams_to_send(now=time.time())
            ]

            # The datagrams are received from an unknown server address.
            with self.assertPacketsDropped(client, ["rejected"] * len(datagrams)):
                for data in datagrams:
                    client.receive_datagram(data, ("6.7.8.9", 4433), now=time.time())

            # The datagrams are discarded.
            self.assertIsNone(client.next_event())
            self.assertEqual(
                [path.addr for path in client._network_paths], [SERVER_ADDR]
            )

            # The same datagrams are received from the known server address.
            for data in datagrams:
                client.receive_datagram(data, SERVER_ADDR, now=time.time())
            self.assertEqual(type(client.next_event()), events.StreamDataReceived)

    def test_receive_datagram_wrong_version(self) -> None:
        client = create_standalone_client(self)

        builder = QuicPacketBuilder(
            host_cid=client._peer_cid.cid,
            is_client=False,
            max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
            peer_cid=client.host_cid,
            version=0x1A2A3A4A,
        )
        crypto = CryptoPair()
        crypto.setup_initial(
            client._peer_cid.cid, is_client=False, version=client._version
        )
        builder.start_packet(QuicPacketType.INITIAL, crypto)
        buf = builder.start_frame(QuicFrameType.PADDING)
        buf.push_bytes(bytes(builder.remaining_flight_space))

        with self.assertPacketsDropped(client, ["unsupported"]):
            for datagram in builder.flush()[0]:
                client.receive_datagram(datagram, SERVER_ADDR, now=time.time())
        self.assertEqual(drop(client), 0)

    def test_receive_datagram_retry(self) -> None:
        """
        A client acts upon a Retry packet by sending a new Initial packet (RFC 9000
        section 17.2.5.2).
        """
        client = create_standalone_client(self)

        client.receive_datagram(
            encode_quic_retry(
                version=client._version,
                source_cid=bytes.fromhex("85abb547bf28be97"),
                destination_cid=client.host_cid,
                original_destination_cid=client._peer_cid.cid,
                retry_token=bytes(16),
            ),
            SERVER_ADDR,
            now=time.time(),
        )
        self.assertEqual(drop(client), 1)

    def test_receive_datagram_retry_after_server_initial(self) -> None:
        """
        A client discards a Retry packet once it has processed a packet from the
        server (RFC 9000 section 17.2.5.2).
        """
        with client_and_server(handshake=False) as (client, server):
            # Client sends INITIAL, server sends INITIAL and HANDSHAKE.
            client.connect(SERVER_ADDR, now=time.time())
            self.assertEqual(roundtrip(client, server), (1, 2))
            self.assertEqual(client._state, QuicConnectionState.CONNECTED)
            self.assertFalse(client._handshake_confirmed)
            peer_cid = client._peer_cid.cid

            with self.assertPacketsDropped(client, ["rejected"]):
                client.receive_datagram(
                    encode_quic_retry(
                        version=client._version,
                        source_cid=bytes.fromhex("85abb547bf28be97"),
                        destination_cid=client.host_cid,
                        original_destination_cid=peer_cid,
                        retry_token=bytes(16),
                    ),
                    SERVER_ADDR,
                    now=time.time(),
                )
            self.assertEqual(client._peer_cid.cid, peer_cid)
            self.assertEqual(client._retry_count, 0)

            # The handshake completes.
            roundtrip_until_done(client, server)
            self.assertTrue(client._handshake_confirmed)

    def test_receive_datagram_retry_empty_token(self) -> None:
        """
        A client discards a Retry packet with an empty Retry Token field (RFC 9000
        section 17.2.5.2).
        """
        client = create_standalone_client(self)

        with self.assertPacketsDropped(client, ["rejected"]):
            client.receive_datagram(
                encode_quic_retry(
                    version=client._version,
                    source_cid=bytes.fromhex("85abb547bf28be97"),
                    destination_cid=client.host_cid,
                    original_destination_cid=client._peer_cid.cid,
                    retry_token=b"",
                ),
                SERVER_ADDR,
                now=time.time(),
            )
        self.assertEqual(drop(client), 0)

    def test_receive_datagram_retry_same_source_cid(self) -> None:
        """
        A client discards a Retry packet whose Source Connection ID is the Destination
        Connection ID of its Initial packet (RFC 9000 section 17.2.5.1).
        """
        client = create_standalone_client(self)

        with self.assertPacketsDropped(client, ["rejected"]):
            client.receive_datagram(
                encode_quic_retry(
                    version=client._version,
                    source_cid=client._peer_cid.cid,
                    destination_cid=client.host_cid,
                    original_destination_cid=client._peer_cid.cid,
                    retry_token=bytes(16),
                ),
                SERVER_ADDR,
                now=time.time(),
            )
        self.assertEqual(drop(client), 0)

    def test_receive_datagram_retry_wrong_destination_cid(self) -> None:
        """
        A client discards a Retry packet whose Destination Connection ID is not one
        it selected (RFC 9000 section 5.2.1).
        """
        client = create_standalone_client(self)

        with self.assertPacketsDropped(client, ["connection_unknown"]):
            client.receive_datagram(
                encode_quic_retry(
                    version=client._version,
                    source_cid=bytes.fromhex("85abb547bf28be97"),
                    destination_cid=bytes.fromhex("c98343fe8f5f0ff4"),
                    original_destination_cid=client._peer_cid.cid,
                    retry_token=bytes(16),
                ),
                SERVER_ADDR,
                now=time.time(),
            )
        self.assertEqual(drop(client), 0)

    def test_receive_datagram_retry_wrong_integrity_tag(self) -> None:
        """
        A client discards a Retry packet whose integrity tag cannot be validated
        (RFC 9000 section 17.2.5.2).
        """
        client = create_standalone_client(self)

        with self.assertPacketsDropped(client, ["rejected"]):
            client.receive_datagram(
                encode_quic_retry(
                    version=client._version,
                    source_cid=bytes.fromhex("85abb547bf28be97"),
                    destination_cid=client.host_cid,
                    original_destination_cid=client._peer_cid.cid,
                    retry_token=bytes(16),
                )[0:-16]
                + bytes(16),
                SERVER_ADDR,
                now=time.time(),
            )
        self.assertEqual(drop(client), 0)

    def test_receive_datagram_retry_wrong_version(self) -> None:
        """
        A client discards a Retry packet in another version than its Initial packet,
        even one it supports (RFC 9369 section 4.1).
        """
        client = create_standalone_client(self)
        self.assertEqual(client._version, QuicProtocolVersion.VERSION_1)

        with self.assertPacketsDropped(client, ["rejected"]):
            client.receive_datagram(
                encode_quic_retry(
                    version=QuicProtocolVersion.VERSION_2,
                    source_cid=bytes.fromhex("85abb547bf28be97"),
                    destination_cid=client.host_cid,
                    original_destination_cid=client._peer_cid.cid,
                    retry_token=bytes(16),
                ),
                SERVER_ADDR,
                now=time.time(),
            )
        self.assertEqual(drop(client), 0)
        self.assertEqual(client._retry_count, 0)

    def test_request_key_update_before_handshake(self) -> None:
        with client_and_server(handshake=False) as (client, server):
            # The key update is deferred until the handshake is confirmed.
            client.request_key_update()

            client.connect(SERVER_ADDR, now=time.time())
            for i in range(3):
                roundtrip(client, server)
            self.assertTrue(client._handshake_confirmed)

            # The server follows the key update.
            client.send_ping(1)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertEqual(client._cryptos[tls.Epoch.ONE_RTT].send.key_phase, 1)
            self.assertEqual(server._cryptos[tls.Epoch.ONE_RTT].send.key_phase, 1)

    def test_request_key_update_before_handshake_confirmed(self) -> None:
        with client_and_server(handshake=False) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())

            # The client completes the handshake, but has not received
            # HANDSHAKE_DONE yet.
            roundtrip(client, server)
            self.assertTrue(client._handshake_complete)
            self.assertFalse(client._handshake_confirmed)

            # The key update is deferred until the handshake is confirmed.
            client.request_key_update()
            self.assertEqual(transfer(client, server), 1)
            self.assertEqual(client._cryptos[tls.Epoch.ONE_RTT].send.key_phase, 0)

            # The client receives HANDSHAKE_DONE.
            transfer(server, client)
            self.assertTrue(client._handshake_confirmed)

            # The server follows the key update.
            client.send_ping(1)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertEqual(client._cryptos[tls.Epoch.ONE_RTT].send.key_phase, 1)
            self.assertEqual(server._cryptos[tls.Epoch.ONE_RTT].send.key_phase, 1)

    def test_request_key_update_server_before_handshake(self) -> None:
        with client_and_server(handshake=False) as (client, server):
            # The key update is deferred until the handshake is confirmed.
            server.request_key_update()

            client.connect(SERVER_ADDR, now=time.time())
            for i in range(3):
                roundtrip(client, server)
            self.assertTrue(server._handshake_confirmed)

            # The client follows the key update.
            server.send_ping(1)
            self.assertEqual(roundtrip(server, client), (1, 1))
            self.assertEqual(client._cryptos[tls.Epoch.ONE_RTT].send.key_phase, 1)
            self.assertEqual(server._cryptos[tls.Epoch.ONE_RTT].send.key_phase, 1)

    def test_handle_ack_frame_ecn(self) -> None:
        client = create_standalone_client(self)

        client._handle_ack_frame(
            client_receive_context(client, epoch=tls.Epoch.INITIAL),
            QuicFrameType.ACK_ECN,
            Buffer(data=b"\x00\x02\x00\x00\x00\x00\x00"),
        )

    def test_handle_ack_frame_negative_packet_number(self) -> None:
        client = create_standalone_client(self)

        # Client receives an ACK frame whose first range goes below zero.
        with self.assertRaises(QuicConnectionError) as cm:
            client._handle_ack_frame(
                client_receive_context(client),
                QuicFrameType.ACK,
                Buffer(data=b"\x00\x02\x00\x01"),
            )
        self.assertEqual(cm.exception.error_code, QuicErrorCode.FRAME_ENCODING_ERROR)
        self.assertEqual(cm.exception.frame_type, QuicFrameType.ACK)
        self.assertEqual(
            cm.exception.reason_phrase, "ACK range contains a negative packet number"
        )

    def test_handle_ack_frame_unsent_packet(self) -> None:
        client = create_standalone_client(self)
        space = client._spaces[tls.Epoch.INITIAL]
        self.assertEqual(space.largest_sent_packet, 0)

        # Client receives an ACK frame for packet 1, which it has not sent.
        with self.assertRaises(QuicConnectionError) as cm:
            client._handle_ack_frame(
                client_receive_context(client, epoch=tls.Epoch.INITIAL),
                QuicFrameType.ACK,
                Buffer(data=b"\x01\x00\x00\x01"),
            )
        self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
        self.assertEqual(cm.exception.frame_type, QuicFrameType.ACK)
        self.assertEqual(
            cm.exception.reason_phrase,
            "ACK frame acknowledges a packet which was not sent",
        )
        self.assertEqual(space.largest_acked_packet, 0)
        self.assertEqual(list(space.sent_packets), [0])

    def test_handle_connection_close_frame(self) -> None:
        with client_and_server() as (client, server):
            server.close(
                error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                frame_type=QuicFrameType.ACK,
                reason_phrase="illegal ACK frame",
            )
            self.assertEqual(roundtrip(server, client), (1, 0))

            self.assertEqual(
                client._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=QuicFrameType.ACK,
                    reason_phrase="illegal ACK frame",
                ),
            )

    def test_handle_connection_close_frame_app(self) -> None:
        with client_and_server() as (client, server):
            server.close(error_code=QuicErrorCode.NO_ERROR, reason_phrase="goodbye")
            self.assertEqual(roundtrip(server, client), (1, 0))

            self.assertEqual(
                client._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.NO_ERROR,
                    frame_type=None,
                    reason_phrase="goodbye",
                ),
            )

    def test_handle_connection_close_frame_app_not_utf8(self) -> None:
        client = create_standalone_client(self)

        client._handle_connection_close_frame(
            client_receive_context(client),
            QuicFrameType.APPLICATION_CLOSE,
            Buffer(data=bytes.fromhex("0008676f6f6462798200")),
        )

        self.assertEqual(
            client._close_event,
            events.ConnectionTerminated(
                error_code=QuicErrorCode.NO_ERROR,
                frame_type=None,
                reason_phrase="",
            ),
        )

    def test_handle_crypto_frame_data_left_at_previous_level(self) -> None:
        client = create_standalone_client(self)
        client_hello = bytes(client._crypto_streams[tls.Epoch.INITIAL].sender._buffer)

        for name, frames in (
            ("incomplete message", [(0, client_hello + b"\x01")]),
            ("complete message", [(0, client_hello + b"\x14\x00\x00\x00")]),
            ("after a gap", [(len(client_hello) + 1, b"\x01"), (0, client_hello)]),
        ):
            with self.subTest(name=name):
                server = create_standalone_server(self)
                for packet_number, (offset, data) in enumerate(frames):
                    server.receive_datagram(
                        crypto_datagram(
                            data=data,
                            host_cid=client.host_cid,
                            is_client=True,
                            offset=offset,
                            packet_number=packet_number,
                        ),
                        CLIENT_ADDR,
                        now=time.time(),
                    )

                self.assertEqual(
                    server._close_event,
                    events.ConnectionTerminated(
                        error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                        frame_type=QuicFrameType.CRYPTO,
                        reason_phrase="CRYPTO data left at the previous "
                        "encryption level",
                    ),
                )

    def test_handle_crypto_frame_finished_in_initial(self) -> None:
        with client_and_server(handshake=False) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            self.assertEqual(roundtrip(client, server), (1, 2))

            # The client sends its FINISHED in an Initial packet.
            initial = server._crypto_streams[tls.Epoch.INITIAL].receiver
            handshake = client._crypto_streams[tls.Epoch.HANDSHAKE].sender
            server.receive_datagram(
                crypto_datagram(
                    data=bytes(handshake._buffer),
                    is_client=True,
                    offset=initial.starting_offset(),
                    original_destination_connection_id=(
                        client.original_destination_connection_id
                    ),
                    packet_number=10,
                    peer_cid=server.host_cid,
                ),
                CLIENT_ADDR,
                now=time.time(),
            )

            self.assertEqual(
                server._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="New CRYPTO data at an unexpected encryption level",
                ),
            )
            self.assertFalse(server._handshake_complete)

    def test_handle_crypto_frame_message_too_large(self) -> None:
        server = create_standalone_server(self)

        # The client's first CRYPTO frame starts a 16 MiB ClientHello.
        data = bytes([tls.HandshakeType.CLIENT_HELLO]) + b"\xff\xff\xff" + bytes(1000)
        server.receive_datagram(
            crypto_datagram(data=data, is_client=True), CLIENT_ADDR, now=time.time()
        )

        # The server refuses it without waiting for the rest.
        self.assertEqual(
            server._close_event,
            events.ConnectionTerminated(
                error_code=QuicErrorCode.CRYPTO_ERROR
                + tls.AlertDescription.illegal_parameter,
                frame_type=QuicFrameType.CRYPTO,
                reason_phrase="TLS message is too large",
            ),
        )

    def test_handle_crypto_frame_new_session_ticket_in_initial(self) -> None:
        ticket_store = SessionTicketStore()
        with client_and_server(
            client_kwargs={"session_ticket_handler": ticket_store.add},
            handshake=False,
        ) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            transfer(client, server)

            # The datagram which completes the client's handshake ends with an
            # Initial packet containing a NEW_SESSION_TICKET.
            buf = BufferWriter()
            tls.push_new_session_ticket(
                buf, tls.NewSessionTicket(ticket_lifetime=86400, ticket=bytes(64))
            )
            initial = server._crypto_streams[tls.Epoch.INITIAL].sender
            datagrams = [x[0] for x in server.datagrams_to_send(now=time.time())]
            datagrams.append(
                crypto_datagram(
                    data=bytes(buf),
                    host_cid=server.host_cid,
                    is_client=False,
                    offset=len(initial._buffer),
                    original_destination_connection_id=(
                        client.original_destination_connection_id
                    ),
                    packet_number=10,
                    peer_cid=client.host_cid,
                )
            )
            client.receive_datagram(b"".join(datagrams), SERVER_ADDR, now=time.time())

            self.assertEqual(
                client._close_event,
                events.ConnectionTerminated(
                    error_code=QuicErrorCode.PROTOCOL_VIOLATION,
                    frame_type=QuicFrameType.CRYPTO,
                    reason_phrase="New CRYPTO data at an unexpected encryption level",
                ),
            )
            self.assertEqual(ticket_store.tickets, {})

    def test_handle_crypto_frame_over_largest_offset(self) -> None:
        with client_and_server() as (client, server):
            # client receives offset + length > 2^62 - 1
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_crypto_frame(
                    client_receive_context(client),
                    QuicFrameType.CRYPTO,
                    Buffer(data=encode_uint_var(UINT_VAR_MAX) + encode_uint_var(1)),
                )
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.FRAME_ENCODING_ERROR
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
            self.assertEqual(
                cm.exception.reason_phrase, "offset + length cannot exceed 2^62 - 1"
            )

    def test_handle_crypto_frame_too_many_ranges(self) -> None:
        with client_and_server() as (client, server):
            stream = client._crypto_streams[tls.Epoch.ONE_RTT]
            start = stream.receiver.starting_offset()

            # Client receives 1-byte CRYPTO frames with 1-byte gaps.
            with self.assertRaises(QuicConnectionError) as cm:
                for offset in range(start + 1, start + 1001, 2):
                    client._handle_crypto_frame(
                        client_receive_context(client),
                        QuicFrameType.CRYPTO,
                        Buffer(
                            data=encode_uint_var(offset) + encode_uint_var(1) + b"\x00"
                        ),
                    )
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.CRYPTO_BUFFER_EXCEEDED
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
            self.assertEqual(
                cm.exception.reason_phrase, "Too many gaps in received data"
            )
            self.assertEqual(len(stream.receiver._chunks), 65)

    def test_enable_manual_flow_control_with_queued_events(self) -> None:
        with client_and_server() as (client, server):
            # Client retrieves the data, which is credited automatically.
            bidi_stream_id = server.get_next_available_stream_id()
            server.send_stream_data(bidi_stream_id, b"01234567")
            roundtrip(server, client)
            consume_events(client)
            self.assertEqual(client._local_max_data_consumed, 8)

            # Client receives more data, including a whole stream which it then
            # discards, but does not retrieve it.
            uni_stream_id = server.get_next_available_stream_id(is_unidirectional=True)
            server.send_stream_data(bidi_stream_id, b"89ab")
            server.send_stream_data(uni_stream_id, b"hey", end_stream=True)
            roundtrip(server, client)
            self.assertNotIn(uni_stream_id, client._streams)
            self.assertEqual(client._local_max_data_consumed, 15)

            # Data which was not retrieved is left to acknowledge.
            client.enable_manual_flow_control()
            client.enable_manual_flow_control()
            stream = client._streams[bidi_stream_id]
            self.assertEqual(stream.max_stream_data_local_consumed, 8)
            self.assertEqual(client._local_max_data_consumed, 8)

            client.acknowledge_stream_data(bidi_stream_id, 4)
            client.acknowledge_stream_data(uni_stream_id, 3)
            self.assertEqual(stream.max_stream_data_local_consumed, 12)
            self.assertEqual(client._local_max_data_consumed, 15)

    def test_excessive_crypto_buffering(self) -> None:
        with client_and_server() as (client, server):
            # The client receives 100 bytes at offsets 10000, 20000, 30000 etc.
            # The limit applies to the span of the data, not to its size.
            highest_good_offset = 0
            with self.assertRaises(QuicConnectionError) as cm:
                # We don't start at zero as we want to force buffering, not cause
                # a TLS error.
                for offset in range(10000, 1000000, 10000):
                    client._handle_crypto_frame(
                        client_receive_context(client),
                        QuicFrameType.CRYPTO,
                        Buffer(
                            data=encode_uint_var(offset)
                            + encode_uint_var(100)
                            + b"\x00" * 100
                        ),
                    )
                    highest_good_offset = offset
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.CRYPTO_BUFFER_EXCEEDED
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
            self.assertEqual(highest_good_offset, (MAX_PENDING_CRYPTO // 10000) * 10000)

    def test_handle_data_blocked_frame(self) -> None:
        with client_and_server() as (client, server):
            # client receives DATA_BLOCKED: 12345
            client._handle_data_blocked_frame(
                client_receive_context(client),
                QuicFrameType.DATA_BLOCKED,
                Buffer(data=encode_uint_var(12345)),
            )

    def test_handle_datagram_frame(self) -> None:
        client = create_standalone_client(self, max_datagram_frame_size=6)

        client._handle_datagram_frame(
            client_receive_context(client),
            QuicFrameType.DATAGRAM,
            Buffer(data=b"hello"),
        )

        self.assertEqual(
            client.next_event(), events.DatagramFrameReceived(data=b"hello")
        )

    def test_handle_datagram_frame_not_allowed(self) -> None:
        client = create_standalone_client(self, max_datagram_frame_size=None)

        with self.assertRaises(QuicConnectionError) as cm:
            client._handle_datagram_frame(
                client_receive_context(client),
                QuicFrameType.DATAGRAM,
                Buffer(data=b"hello"),
            )
        self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
        self.assertEqual(cm.exception.frame_type, QuicFrameType.DATAGRAM)
        self.assertEqual(cm.exception.reason_phrase, "Unexpected DATAGRAM frame")

    def test_handle_datagram_frame_too_large(self) -> None:
        client = create_standalone_client(self, max_datagram_frame_size=5)

        with self.assertRaises(QuicConnectionError) as cm:
            client._handle_datagram_frame(
                client_receive_context(client),
                QuicFrameType.DATAGRAM,
                Buffer(data=b"hello"),
            )
        self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
        self.assertEqual(cm.exception.frame_type, QuicFrameType.DATAGRAM)
        self.assertEqual(cm.exception.reason_phrase, "Unexpected DATAGRAM frame")

    def test_handle_datagram_frame_with_length(self) -> None:
        client = create_standalone_client(self, max_datagram_frame_size=7)

        client._handle_datagram_frame(
            client_receive_context(client),
            QuicFrameType.DATAGRAM_WITH_LENGTH,
            Buffer(data=b"\x05hellojunk"),
        )

        self.assertEqual(
            client.next_event(), events.DatagramFrameReceived(data=b"hello")
        )

    def test_handle_datagram_frame_with_length_not_allowed(self) -> None:
        client = create_standalone_client(self, max_datagram_frame_size=None)

        with self.assertRaises(QuicConnectionError) as cm:
            client._handle_datagram_frame(
                client_receive_context(client),
                QuicFrameType.DATAGRAM_WITH_LENGTH,
                Buffer(data=b"\x05hellojunk"),
            )
        self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
        self.assertEqual(cm.exception.frame_type, QuicFrameType.DATAGRAM_WITH_LENGTH)
        self.assertEqual(cm.exception.reason_phrase, "Unexpected DATAGRAM frame")

    def test_handle_datagram_frame_with_length_too_large(self) -> None:
        client = create_standalone_client(self, max_datagram_frame_size=6)

        with self.assertRaises(QuicConnectionError) as cm:
            client._handle_datagram_frame(
                client_receive_context(client),
                QuicFrameType.DATAGRAM_WITH_LENGTH,
                Buffer(data=b"\x05hellojunk"),
            )
        self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
        self.assertEqual(cm.exception.frame_type, QuicFrameType.DATAGRAM_WITH_LENGTH)
        self.assertEqual(cm.exception.reason_phrase, "Unexpected DATAGRAM frame")

    def test_handle_handshake_done_not_allowed(self) -> None:
        with client_and_server() as (client, server):
            # server receives HANDSHAKE_DONE frame
            with self.assertRaises(QuicConnectionError) as cm:
                server._handle_handshake_done_frame(
                    client_receive_context(server),
                    QuicFrameType.HANDSHAKE_DONE,
                    Buffer(data=b""),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.HANDSHAKE_DONE)
            self.assertEqual(
                cm.exception.reason_phrase,
                "Clients must not send HANDSHAKE_DONE frames",
            )

    def test_handle_max_data_frame(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(client._remote_max_data, 1048576)

            # client receives MAX_DATA raising limit
            client._handle_max_data_frame(
                client_receive_context(client),
                QuicFrameType.MAX_DATA,
                Buffer(data=encode_uint_var(1048577)),
            )
            self.assertEqual(client._remote_max_data, 1048577)

    def test_handle_max_stream_data_frame(self) -> None:
        with client_and_server() as (client, server):
            # client creates bidirectional stream 0
            stream = client._get_or_create_stream_for_send(stream_id=0)
            self.assertEqual(stream.max_stream_data_remote, 1048576)

            # client receives MAX_STREAM_DATA raising limit
            client._handle_max_stream_data_frame(
                client_receive_context(client),
                QuicFrameType.MAX_STREAM_DATA,
                Buffer(data=b"\x00" + encode_uint_var(1048577)),
            )
            self.assertEqual(stream.max_stream_data_remote, 1048577)

            # client receives MAX_STREAM_DATA lowering limit
            client._handle_max_stream_data_frame(
                client_receive_context(client),
                QuicFrameType.MAX_STREAM_DATA,
                Buffer(data=b"\x00" + encode_uint_var(1048575)),
            )
            self.assertEqual(stream.max_stream_data_remote, 1048577)

    def test_handle_max_stream_data_frame_receive_only(self) -> None:
        with client_and_server() as (client, server):
            # server creates unidirectional stream 3
            server.send_stream_data(stream_id=3, data=b"hello")

            # client receives MAX_STREAM_DATA: 3, 1
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_max_stream_data_frame(
                    client_receive_context(client),
                    QuicFrameType.MAX_STREAM_DATA,
                    Buffer(data=b"\x03\x01"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_STATE_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.MAX_STREAM_DATA)
            self.assertEqual(cm.exception.reason_phrase, "Stream is receive-only")

    def test_handle_max_streams_bidi_frame(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(client._remote_max_streams_bidi, 128)

            # client receives MAX_STREAMS_BIDI raising limit
            client._handle_max_streams_bidi_frame(
                client_receive_context(client),
                QuicFrameType.MAX_STREAMS_BIDI,
                Buffer(data=encode_uint_var(129)),
            )
            self.assertEqual(client._remote_max_streams_bidi, 129)

            # client receives MAX_STREAMS_BIDI lowering limit
            client._handle_max_streams_bidi_frame(
                client_receive_context(client),
                QuicFrameType.MAX_STREAMS_BIDI,
                Buffer(data=encode_uint_var(127)),
            )
            self.assertEqual(client._remote_max_streams_bidi, 129)

            # client receives invalid MAX_STREAMS_BIDI
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_max_streams_bidi_frame(
                    client_receive_context(client),
                    QuicFrameType.MAX_STREAMS_BIDI,
                    Buffer(data=encode_uint_var(STREAM_COUNT_MAX + 1)),
                )
            self.assertEqual(
                cm.exception.error_code,
                QuicErrorCode.FRAME_ENCODING_ERROR,
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.MAX_STREAMS_BIDI)
            self.assertEqual(
                cm.exception.reason_phrase, "Maximum Streams cannot exceed 2^60"
            )

    def test_handle_max_streams_uni_frame(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(client._remote_max_streams_uni, 128)

            # client receives MAX_STREAMS_UNI raising limit
            client._handle_max_streams_uni_frame(
                client_receive_context(client),
                QuicFrameType.MAX_STREAMS_UNI,
                Buffer(data=encode_uint_var(129)),
            )
            self.assertEqual(client._remote_max_streams_uni, 129)

            # client receives MAX_STREAMS_UNI raising limit
            client._handle_max_streams_uni_frame(
                client_receive_context(client),
                QuicFrameType.MAX_STREAMS_UNI,
                Buffer(data=encode_uint_var(127)),
            )
            self.assertEqual(client._remote_max_streams_uni, 129)

            # client receives invalid MAX_STREAMS_UNI
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_max_streams_uni_frame(
                    client_receive_context(client),
                    QuicFrameType.MAX_STREAMS_UNI,
                    Buffer(data=encode_uint_var(STREAM_COUNT_MAX + 1)),
                )
            self.assertEqual(
                cm.exception.error_code,
                QuicErrorCode.FRAME_ENCODING_ERROR,
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.MAX_STREAMS_UNI)
            self.assertEqual(
                cm.exception.reason_phrase, "Maximum Streams cannot exceed 2^60"
            )

    def test_handle_new_connection_id_duplicate(self) -> None:
        with client_and_server() as (client, server):
            buf = new_connection_id(sequence_number=7)

            # client receives NEW_CONNECTION_ID
            client._handle_new_connection_id_frame(
                client_receive_context(client),
                QuicFrameType.NEW_CONNECTION_ID,
                buf,
            )

            self.assertEqual(client._peer_cid.sequence_number, 0)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [1, 2, 3, 4, 5, 6, 7]
            )

    def test_handle_new_connection_id_over_limit(self) -> None:
        with client_and_server() as (client, server):
            buf = new_connection_id(sequence_number=8)

            # client receives NEW_CONNECTION_ID
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_new_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.NEW_CONNECTION_ID,
                    buf,
                )
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.CONNECTION_ID_LIMIT_ERROR
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.NEW_CONNECTION_ID)
            self.assertEqual(
                cm.exception.reason_phrase, "Too many active connection IDs"
            )

    def test_handle_new_connection_id_with_retire_prior_to(self) -> None:
        with client_and_server() as (client, server):
            buf = new_connection_id(sequence_number=8, retire_prior_to=2)
            client._spin_bit = True

            # client receives NEW_CONNECTION_ID
            client._handle_new_connection_id_frame(
                client_receive_context(client),
                QuicFrameType.NEW_CONNECTION_ID,
                buf,
            )

            self.assertEqual(client._peer_cid.sequence_number, 2)
            self.assertFalse(client._spin_bit)
            self.assertEqual(
                sequence_numbers(client._peer_cid_available), [3, 4, 5, 6, 7, 8]
            )

    def test_handle_new_connection_id_with_retire_prior_to_lower(self) -> None:
        with client_and_server() as (client, server):
            buf = new_connection_id(sequence_number=80, retire_prior_to=80)

            # client receives NEW_CONNECTION_ID
            client._handle_new_connection_id_frame(
                client_receive_context(client),
                QuicFrameType.NEW_CONNECTION_ID,
                buf,
            )

            self.assertEqual(client._peer_cid.sequence_number, 80)
            self.assertEqual(sequence_numbers(client._peer_cid_available), [])

            buf = new_connection_id(sequence_number=30, retire_prior_to=30)

            # client receives NEW_CONNECTION_ID
            client._handle_new_connection_id_frame(
                client_receive_context(client),
                QuicFrameType.NEW_CONNECTION_ID,
                buf,
            )

            self.assertEqual(client._peer_cid.sequence_number, 80)
            self.assertEqual(sequence_numbers(client._peer_cid_available), [])

    def test_handle_new_connection_id_with_retire_prior_to_rotation(self) -> None:
        with client_and_server() as (client, server):
            for sequence_number in range(8, 108):
                buf = new_connection_id(
                    sequence_number=sequence_number, retire_prior_to=sequence_number
                )

                # client receives NEW_CONNECTION_ID
                client._handle_new_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.NEW_CONNECTION_ID,
                    buf,
                )

                # Simulate the RETIRE_CONNECTION_ID frames being acknowledged.
                client._retire_connection_ids.clear()

            # Sequence numbers of retired CIDs are forgotten.
            self.assertEqual(client._peer_cid.sequence_number, 107)
            self.assertEqual(client._peer_cid_sequence_numbers, {107})

    def test_handle_excessive_new_connection_id_retires(self) -> None:
        with client_and_server() as (client, server):
            for i in range(25):
                sequence_number = 8 + i
                buf = new_connection_id(
                    sequence_number=sequence_number, retire_prior_to=sequence_number
                )

                # client receives NEW_CONNECTION_ID
                client._handle_new_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.NEW_CONNECTION_ID,
                    buf,
                )

            # So far, so good!  We should be at the (default) limit of 4*8 pending
            # retirements.
            self.assertEqual(len(client._retire_connection_ids), 32)

            # Now we will go one too many!
            sequence_number = 8 + 25
            buf = new_connection_id(
                sequence_number=sequence_number, retire_prior_to=sequence_number
            )
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_new_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.NEW_CONNECTION_ID,
                    buf,
                )
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.CONNECTION_ID_LIMIT_ERROR
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.NEW_CONNECTION_ID)
            self.assertEqual(
                cm.exception.reason_phrase, "Too many pending retired connection IDs"
            )

    def test_handle_new_connection_id_with_connection_id_invalid(self) -> None:
        with client_and_server() as (client, server):
            buf = new_connection_id(
                sequence_number=8, retire_prior_to=2, connection_id=bytes(21)
            )

            # client receives NEW_CONNECTION_ID
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_new_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.NEW_CONNECTION_ID,
                    buf,
                )
            self.assertEqual(
                cm.exception.error_code,
                QuicErrorCode.FRAME_ENCODING_ERROR,
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.NEW_CONNECTION_ID)
            self.assertEqual(
                cm.exception.reason_phrase,
                "Length must be greater than 0 and less than 20",
            )

    def test_handle_new_connection_id_with_retire_prior_to_invalid(self) -> None:
        with client_and_server() as (client, server):
            buf = new_connection_id(sequence_number=8, retire_prior_to=9)

            # client receives NEW_CONNECTION_ID
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_new_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.NEW_CONNECTION_ID,
                    buf,
                )
            self.assertEqual(
                cm.exception.error_code,
                QuicErrorCode.PROTOCOL_VIOLATION,
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.NEW_CONNECTION_ID)
            self.assertEqual(
                cm.exception.reason_phrase,
                "Retire Prior To is greater than Sequence Number",
            )

    def test_handle_new_token_frame(self) -> None:
        new_token = None

        def token_handler(token: bytes) -> None:
            nonlocal new_token
            new_token = token

        with client_and_server(client_kwargs={"token_handler": token_handler}) as (
            client,
            server,
        ):
            # client receives NEW_TOKEN
            client._handle_new_token_frame(
                client_receive_context(client),
                QuicFrameType.NEW_TOKEN,
                Buffer(data=bytes.fromhex("080102030405060708")),
            )

        self.assertEqual(new_token, bytes.fromhex("0102030405060708"))

    def test_handle_new_token_frame_from_client(self) -> None:
        with client_and_server() as (client, server):
            # server receives NEW_TOKEN
            with self.assertRaises(QuicConnectionError) as cm:
                server._handle_new_token_frame(
                    client_receive_context(client),
                    QuicFrameType.NEW_TOKEN,
                    Buffer(data=bytes.fromhex("080102030405060708")),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.NEW_TOKEN)
            self.assertEqual(
                cm.exception.reason_phrase, "Clients must not send NEW_TOKEN frames"
            )

    def test_handle_path_challenge_frame(self) -> None:
        with client_and_server() as (client, server):
            # client changes address and sends some data
            client.send_stream_data(0, b"01234567")
            for data, addr in client.datagrams_to_send(now=time.time()):
                server.receive_datagram(data, ("1.2.3.4", 2345), now=time.time())

            # check paths
            self.assertEqual(len(server._network_paths), 2)
            self.assertEqual(server._network_paths[0].addr, ("1.2.3.4", 2345))
            self.assertFalse(server._network_paths[0].is_validated)
            self.assertEqual(server._network_paths[1].addr, ("1.2.3.4", 1234))
            self.assertTrue(server._network_paths[1].is_validated)

            # server sends PATH_CHALLENGE and receives PATH_RESPONSE
            for data, addr in server.datagrams_to_send(now=time.time()):
                client.receive_datagram(data, SERVER_ADDR, now=time.time())
            for data, addr in client.datagrams_to_send(now=time.time()):
                server.receive_datagram(data, ("1.2.3.4", 2345), now=time.time())

            # check paths
            self.assertEqual(server._network_paths[0].addr, ("1.2.3.4", 2345))
            self.assertTrue(server._network_paths[0].is_validated)
            self.assertEqual(server._network_paths[1].addr, ("1.2.3.4", 1234))
            self.assertTrue(server._network_paths[1].is_validated)

    def test_handle_path_challenge_frame_padding(self) -> None:
        with client_and_server() as (client, server):
            # client changes address and sends some data
            client.send_stream_data(0, b"01234567")
            bytes_received = 0
            for data, addr in client.datagrams_to_send(now=time.time()):
                bytes_received += len(data)
                server.receive_datagram(data, ("1.2.3.4", 2345), now=time.time())

            # The server's PATH_CHALLENGE is padded up to the anti-amplification
            # limit of the new path.
            datagrams = server.datagrams_to_send(now=time.time())
            self.assertEqual(datagram_sizes(datagrams), [3 * bytes_received])

            # The client's PATH_RESPONSE is padded to 1200 bytes.
            for data, addr in datagrams:
                client.receive_datagram(data, SERVER_ADDR, now=time.time())
            self.assertEqual(
                datagram_sizes(client.datagrams_to_send(now=time.time())), [1200]
            )

    def test_handle_path_challenge_response_on_different_path(self) -> None:
        with client_and_server() as (client, server):
            # client changes address and sends some data
            client.send_stream_data(0, b"01234567")
            for data, addr in client.datagrams_to_send(now=time.time()):
                server.receive_datagram(data, ("1.2.3.4", 2345), now=time.time())

            # check paths
            self.assertEqual(len(server._network_paths), 2)
            self.assertEqual(server._network_paths[0].addr, ("1.2.3.4", 2345))
            self.assertFalse(server._network_paths[0].is_validated)
            self.assertEqual(server._network_paths[1].addr, ("1.2.3.4", 1234))
            self.assertTrue(server._network_paths[1].is_validated)

            # server sends PATH_CHALLENGE and receives PATH_RESPONSE on the 1234
            # path instead of the expected 2345 path.
            for data, addr in server.datagrams_to_send(now=time.time()):
                client.receive_datagram(data, SERVER_ADDR, now=time.time())
            for data, addr in client.datagrams_to_send(now=time.time()):
                server.receive_datagram(data, ("1.2.3.4", 1234), now=time.time())

            # check paths; note that the order is backwards from the prior test
            # as receiving on 1234 promotes it to first in the list
            self.assertEqual(server._network_paths[0].addr, ("1.2.3.4", 1234))
            self.assertTrue(server._network_paths[0].is_validated)
            self.assertEqual(server._network_paths[1].addr, ("1.2.3.4", 2345))
            self.assertTrue(server._network_paths[1].is_validated)

    def test_is_closing(self) -> None:
        with client_and_server() as (client, server):
            consume_events(client)
            consume_events(server)
            self.assertFalse(client.is_closing())
            self.assertFalse(server.is_closing())

            # The connection is closing as soon as close() is called.
            client.close()
            self.assertTrue(client.is_closing())

            # The peer is closing once it receives CONNECTION_CLOSE.
            self.assertEqual(roundtrip(client, server), (1, 0))
            self.assertTrue(server.is_closing())

            # Both stay closing once the connection is closed.
            for connection in (client, server):
                connection.handle_timer(connection.get_timer())
                self.assertEvents(connection, [events.ConnectionTerminated])
                self.assertTrue(connection.is_closing())

    def test_is_closing_after_idle_timeout(self) -> None:
        with client_and_server() as (client, server):
            consume_events(client)
            self.assertFalse(client.is_closing())

            client.handle_timer(client.get_timer())
            self.assertEvents(client, [events.ConnectionTerminated])
            self.assertTrue(client.is_closing())

    def test_local_path_challenges_are_bounded(self) -> None:
        network_path = QuicNetworkPath(("1.2.3.4", 2345))
        for i in range(MAX_LOCAL_CHALLENGES + 2):
            network_path.local_challenges.append(int.to_bytes(i, 8, "big"))
        self.assertEqual(
            list(network_path.local_challenges),
            [int.to_bytes(i, 8, "big") for i in range(2, MAX_LOCAL_CHALLENGES + 2)],
        )

    def test_network_paths_are_bounded(self) -> None:
        with client_and_server() as (client, server):
            # client sends a fresh packet from many different ports
            for port in range(2000, 2000 + MAX_NETWORK_PATHS + 10):
                client.send_ping(port)
                for data, addr in client.datagrams_to_send(now=time.time()):
                    server.receive_datagram(data, ("1.2.3.4", port), now=time.time())

            # check paths
            self.assertEqual(len(server._network_paths), MAX_NETWORK_PATHS)
            self.assertEqual(
                server._network_paths[0].addr, ("1.2.3.4", 2000 + MAX_NETWORK_PATHS + 9)
            )

    def test_network_paths_eviction_prefers_unvalidated(self) -> None:
        with client_and_server() as (client, server):
            server._add_network_path(QuicNetworkPath(("1.2.3.4", 2000)))
            server._add_network_path(
                QuicNetworkPath(("1.2.3.4", 2001), is_validated=True)
            )
            for port in range(2002, 2002 + MAX_NETWORK_PATHS):
                server._add_network_path(QuicNetworkPath(("1.2.3.4", port)))

            # the active path and validated path are kept
            self.assertEqual(len(server._network_paths), MAX_NETWORK_PATHS)
            self.assertEqual(server._network_paths[0].addr, ("1.2.3.4", 1234))
            self.assertEqual(server._network_paths[1].addr, ("1.2.3.4", 2001))
            self.assertEqual(
                server._network_paths[-1].addr, ("1.2.3.4", 2001 + MAX_NETWORK_PATHS)
            )

    def test_network_paths_eviction_all_validated(self) -> None:
        with client_and_server() as (client, server):
            for port in range(2000, 2000 + MAX_NETWORK_PATHS - 1):
                server._add_network_path(
                    QuicNetworkPath(("1.2.3.4", port), is_validated=True)
                )

            # the oldest non-active path is evicted, not the one being added
            server._add_network_path(QuicNetworkPath(("1.2.3.4", 3000)))
            self.assertEqual(len(server._network_paths), MAX_NETWORK_PATHS)
            self.assertEqual(server._network_paths[0].addr, ("1.2.3.4", 1234))
            self.assertEqual(server._network_paths[1].addr, ("1.2.3.4", 2001))
            self.assertEqual(server._network_paths[-1].addr, ("1.2.3.4", 3000))

    def test_network_paths_eviction_retires_connection_id(self) -> None:
        with client_and_server() as (client, server):
            # A path has a connection ID reserved for it.
            network_path = QuicNetworkPath(("1.2.3.4", 2000))
            network_path.peer_cid = server._peer_cid_available.pop(0)
            server._add_network_path(network_path)
            for port in range(2001, 2001 + MAX_NETWORK_PATHS - 1):
                server._add_network_path(QuicNetworkPath(("1.2.3.4", port)))

            # The path is evicted and its connection ID is retired.
            self.assertNotIn(network_path, server._network_paths)
            self.assertEqual(server._retire_connection_ids, [1])

    def test_remote_path_challenges_are_bounded(self) -> None:
        with client_and_server() as (client, server):
            challenges = [os.urandom(8) for i in range(MAX_REMOTE_CHALLENGES + 2)]
            for challenge in challenges:
                client._handle_path_challenge_frame(
                    client_receive_context(client),
                    QuicFrameType.PATH_CHALLENGE,
                    Buffer(data=challenge),
                )
            self.assertEqual(
                list(client._network_paths[0].remote_challenges),
                challenges[0:MAX_REMOTE_CHALLENGES],
            )

    def test_handle_path_response_frame_after_other_challenges(self) -> None:
        with client_and_server() as (client, server):
            network_path = QuicNetworkPath(("1.2.3.4", 2345))
            server._add_network_path(network_path)
            network_path.local_challenges.append(bytes(8))

            # Every other path sends more challenges than it keeps before the
            # response arrives.
            for port in range(3000, 3000 + MAX_NETWORK_PATHS - 2):
                server._add_network_path(QuicNetworkPath(("1.2.3.4", port)))
            self.assertEqual(len(server._network_paths), MAX_NETWORK_PATHS)
            for i, other_path in enumerate(server._network_paths):
                if other_path is not network_path:
                    for j in range(MAX_LOCAL_CHALLENGES + 1):
                        other_path.local_challenges.append(
                            bytes([i + 1, j, 0, 0, 0, 0, 0, 0])
                        )

            # The response still validates the path, and its challenges are cleared.
            server._handle_path_response_frame(
                client_receive_context(client),
                QuicFrameType.PATH_RESPONSE,
                Buffer(data=bytes(8)),
            )
            self.assertTrue(network_path.is_validated)
            self.assertEqual(len(network_path.local_challenges), 0)

    def test_handle_path_response_frame_unknown(self) -> None:
        with client_and_server() as (client, server):
            # The server sent more challenges on a path than it keeps, so the first
            # one was dropped.
            network_path = QuicNetworkPath(("1.2.3.4", 2345))
            server._add_network_path(network_path)
            for i in range(MAX_LOCAL_CHALLENGES + 1):
                network_path.local_challenges.append(int.to_bytes(i, 8, "big"))

            # The response to the evicted challenge is ignored.
            server._handle_path_response_frame(
                client_receive_context(client),
                QuicFrameType.PATH_RESPONSE,
                Buffer(data=int.to_bytes(0, 8, "big")),
            )
            self.assertFalse(network_path.is_validated)

            # A response to a challenge which is still kept validates the path.
            server._handle_path_response_frame(
                client_receive_context(client),
                QuicFrameType.PATH_RESPONSE,
                Buffer(data=int.to_bytes(1, 8, "big")),
            )
            self.assertTrue(network_path.is_validated)

    def test_handle_reset_stream_at_frame_before_reliable_data(self) -> None:
        """
        Data a reset leaves undelivered counts as consumed once the reliable
        size is delivered (RFC 9000 section 4.5).
        """
        with client_and_server(client_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            consume_events(client)

            # Client receives RESET_STREAM_AT before the data up to the reliable size.
            client._handle_reset_stream_frame(
                client_receive_context(client),
                QuicFrameType.RESET_STREAM_AT,
                Buffer(data=b"".join(encode_uint_var(x) for x in (1, 7, 1000, 10))),
            )
            self.assertIsNone(client.next_event())
            self.assertEqual(client._local_max_data.used, 1000)
            self.assertEqual(client._local_max_data_consumed, 0)

            # Client receives the data up to the reliable size.
            client._handle_stream_frame(
                client_receive_context(client),
                QuicFrameType.STREAM_BASE | 6,
                Buffer(
                    data=encode_uint_var(1)
                    + encode_uint_var(0)
                    + encode_uint_var(10)
                    + b"0123456789"
                ),
            )
            self.assertEqual(
                client.next_event(),
                events.StreamDataReceived(
                    data=b"0123456789", end_stream=False, stream_id=1
                ),
            )
            self.assertEqual(
                client.next_event(), events.StreamReset(error_code=7, stream_id=1)
            )
            self.assertEqual(client._local_max_data.used, 1000)
            self.assertEqual(client._local_max_data_consumed, 1000)

    def test_handle_reset_stream_at_frame_not_advertised(self) -> None:
        with client_and_server() as (client, server):
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_reset_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.RESET_STREAM_AT,
                    Buffer(data=b"\x01\x07\x00\x00"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)

    def test_handle_reset_stream_at_frame_over_limits(self) -> None:
        with client_and_server(client_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            # The final size exceeds the stream's limit, then the connection's.
            for final_size in (
                client._local_max_stream_data_bidi_remote + 1,
                client._local_max_data.value + 1,
            ):
                data = b"".join(encode_uint_var(x) for x in (1, 7, final_size, 0))
                with (
                    self.subTest(final_size=final_size),
                    self.assertRaises(QuicConnectionError) as cm,
                ):
                    client._handle_reset_stream_frame(
                        client_receive_context(client),
                        QuicFrameType.RESET_STREAM_AT,
                        Buffer(data=data),
                    )
                self.assertEqual(
                    cm.exception.error_code, QuicErrorCode.FLOW_CONTROL_ERROR
                )

    def test_handle_reset_stream_at_frame_reliable_size_exceeds_final_size(
        self,
    ) -> None:
        with client_and_server(client_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            client._handle_reset_stream_frame(
                client_receive_context(client),
                QuicFrameType.RESET_STREAM,
                Buffer(data=b"\x01\x07\x03"),
            )
            self.assertTrue(client._streams[1].receiver.is_finished)

            # The frame is rejected on a stream which was already reset, and on a
            # stream the client cannot receive on.
            for stream_id in (1, 2):
                with (
                    self.subTest(stream_id=stream_id),
                    self.assertRaises(QuicConnectionError) as cm,
                ):
                    client._handle_reset_stream_frame(
                        client_receive_context(client),
                        QuicFrameType.RESET_STREAM_AT,
                        Buffer(data=bytes([stream_id, 7, 3, 4])),
                    )
                self.assertEqual(
                    cm.exception.error_code, QuicErrorCode.FRAME_ENCODING_ERROR
                )

    def test_handle_reset_stream_at_frame_twice(self) -> None:
        with client_and_server(client_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            # The final size only counts once towards flow control.
            for _ in range(2):
                client._handle_reset_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.RESET_STREAM_AT,
                    Buffer(data=b"\x01\x07\x08\x04"),
                )
            self.assertEqual(client._local_max_data.used, 8)

    def test_handle_padding_frame(self) -> None:
        client = create_standalone_client(self)

        # no more padding
        buf = Buffer(data=b"")
        client._handle_padding_frame(
            client_receive_context(client), QuicFrameType.PADDING, buf
        )
        self.assertEqual(buf.tell(), 0)

        # padding until end
        buf = Buffer(data=bytes(10))
        client._handle_padding_frame(
            client_receive_context(client), QuicFrameType.PADDING, buf
        )
        self.assertEqual(buf.tell(), 10)

        # padding then something else
        buf = Buffer(data=bytes(10) + b"\x01")
        context = client_receive_context(client)
        client._handle_padding_frame(context, QuicFrameType.PADDING, buf)
        self.assertEqual(buf.tell(), 10)

        # The frame type byte is part of the logged padding.
        self.assertEqual(
            context.quic_logger_frames,
            [{"frame_type": "padding", "raw": {"payload_length": 11}}],
        )

    def test_handle_reset_stream_frame(self) -> None:
        stream_id = 0
        with client_and_server() as (client, server):
            # client creates bidirectional stream
            client.send_stream_data(stream_id=stream_id, data=b"hello")
            consume_events(client)

            # client receives RESET_STREAM
            client._handle_reset_stream_frame(
                client_receive_context(client),
                QuicFrameType.RESET_STREAM,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(QuicErrorCode.INTERNAL_ERROR)
                    + encode_uint_var(0)
                ),
            )

            event = client.next_event()
            assert isinstance(event, events.StreamReset)
            self.assertEqual(event.error_code, QuicErrorCode.INTERNAL_ERROR)
            self.assertEqual(event.stream_id, stream_id)

    def test_handle_reset_stream_frame_after_reset_stream_at(self) -> None:
        with client_and_server(client_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            client._handle_reset_stream_frame(
                client_receive_context(client),
                QuicFrameType.RESET_STREAM_AT,
                Buffer(data=b"\x01\x07\x08\x03"),
            )

            # A RESET_STREAM cannot change the error code.
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_reset_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.RESET_STREAM,
                    Buffer(data=b"\x01\x08\x08"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_STATE_ERROR)

    def test_handle_reset_stream_frame_below_received_data(self) -> None:
        stream_id = 1
        with client_and_server() as (client, server):
            # The client receives 8 bytes of data.
            client._handle_stream_frame(
                client_receive_context(client),
                QuicFrameType.STREAM_BASE | 6,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(0)
                    + encode_uint_var(8)
                    + b"01234567"
                ),
            )

            # The client receives RESET_STREAM at offset 5.
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_reset_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.RESET_STREAM,
                    Buffer(
                        data=encode_uint_var(stream_id)
                        + encode_uint_var(QuicErrorCode.NO_ERROR)
                        + encode_uint_var(5)
                    ),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.FINAL_SIZE_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.RESET_STREAM)
            self.assertEqual(
                cm.exception.reason_phrase, "Data received beyond final size"
            )

    def test_handle_reset_stream_frame_final_size_error(self) -> None:
        stream_id = 0
        with client_and_server() as (client, server):
            # client creates bidirectional stream
            client.send_stream_data(stream_id=stream_id, data=b"hello")
            consume_events(client)

            # client receives RESET_STREAM at offset 8
            client._handle_reset_stream_frame(
                client_receive_context(client),
                QuicFrameType.RESET_STREAM,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(QuicErrorCode.NO_ERROR)
                    + encode_uint_var(8)
                ),
            )

            event = client.next_event()
            assert isinstance(event, events.StreamReset)
            self.assertEqual(event.error_code, QuicErrorCode.NO_ERROR)
            self.assertEqual(event.stream_id, stream_id)

            # client receives RESET_STREAM at offset 5
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_reset_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.RESET_STREAM,
                    Buffer(
                        data=encode_uint_var(stream_id)
                        + encode_uint_var(QuicErrorCode.NO_ERROR)
                        + encode_uint_var(5)
                    ),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.FINAL_SIZE_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.RESET_STREAM)
            self.assertEqual(cm.exception.reason_phrase, "Cannot change final size")

    def test_handle_reset_stream_frame_flow_control(self) -> None:
        stream_id = 0
        reset_stream_data = (
            encode_uint_var(stream_id)
            + encode_uint_var(QuicErrorCode.NO_ERROR)
            + encode_uint_var(8)
        )
        with client_and_server() as (client, server):
            # client creates bidirectional stream
            client.send_stream_data(stream_id=stream_id, data=b"hello")
            consume_events(client)
            consumed = client._local_max_data_consumed
            used = client._local_max_data.used

            # client receives RESET_STREAM at offset 8
            client._handle_reset_stream_frame(
                client_receive_context(client),
                QuicFrameType.RESET_STREAM,
                Buffer(data=reset_stream_data),
            )
            self.assertEqual(client._local_max_data_consumed, consumed + 8)
            self.assertEqual(client._local_max_data.used, used + 8)

            # client receives the same RESET_STREAM again
            client._handle_reset_stream_frame(
                client_receive_context(client),
                QuicFrameType.RESET_STREAM,
                Buffer(data=reset_stream_data),
            )
            self.assertEqual(client._local_max_data_consumed, consumed + 8)
            self.assertEqual(client._local_max_data.used, used + 8)

            # client receives data which was sent before the reset
            client._handle_stream_frame(
                client_receive_context(client),
                QuicFrameType.STREAM_BASE | 6,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(0)
                    + encode_uint_var(8)
                    + b"01234567"
                ),
            )
            self.assertEqual(client._local_max_data_consumed, consumed + 8)
            self.assertEqual(client._local_max_data.used, used + 8)

    def test_handle_reset_stream_frame_over_max_data(self) -> None:
        stream_id = 0
        with client_and_server() as (client, server):
            # client creates bidirectional stream
            client.send_stream_data(stream_id=stream_id, data=b"hello")
            consume_events(client)

            # artificially raise received data counter
            client._local_max_data.used = client._local_max_data.value

            # client receives RESET_STREAM frame
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_reset_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.RESET_STREAM,
                    Buffer(
                        data=encode_uint_var(stream_id)
                        + encode_uint_var(QuicErrorCode.NO_ERROR)
                        + encode_uint_var(1)
                    ),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.FLOW_CONTROL_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.RESET_STREAM)
            self.assertEqual(cm.exception.reason_phrase, "Over connection data limit")

    def test_handle_reset_stream_frame_over_max_stream_data(self) -> None:
        stream_id = 0
        with client_and_server() as (client, server):
            # client creates bidirectional stream
            client.send_stream_data(stream_id=stream_id, data=b"hello")
            consume_events(client)

            # client receives STREAM frame
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_reset_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.RESET_STREAM,
                    Buffer(
                        data=encode_uint_var(stream_id)
                        + encode_uint_var(QuicErrorCode.NO_ERROR)
                        + encode_uint_var(client._local_max_stream_data_bidi_local + 1)
                    ),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.FLOW_CONTROL_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.RESET_STREAM)
            self.assertEqual(cm.exception.reason_phrase, "Over stream data limit")

    def test_handle_reset_stream_frame_send_only(self) -> None:
        with client_and_server() as (client, server):
            # client creates unidirectional stream 2
            client.send_stream_data(stream_id=2, data=b"hello")

            # client receives RESET_STREAM
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_reset_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.RESET_STREAM,
                    Buffer(data=bytes.fromhex("021100")),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_STATE_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.RESET_STREAM)
            self.assertEqual(cm.exception.reason_phrase, "Stream is send-only")

    def test_handle_reset_stream_frame_twice(self) -> None:
        stream_id = 3
        reset_stream_data = (
            encode_uint_var(QuicFrameType.RESET_STREAM)
            + encode_uint_var(stream_id)
            + encode_uint_var(QuicErrorCode.INTERNAL_ERROR)
            + encode_uint_var(5)
        )
        with client_and_server() as (client, server):
            # server creates unidirectional stream
            server.send_stream_data(stream_id=stream_id, data=b"hello")
            roundtrip(server, client)
            consume_events(client)

            # client receives RESET_STREAM
            client._payload_received(client_receive_context(client), reset_stream_data)

            event = client.next_event()
            assert isinstance(event, events.StreamReset)
            self.assertEqual(event.error_code, QuicErrorCode.INTERNAL_ERROR)
            self.assertEqual(event.stream_id, stream_id)

            # stream gets discarded
            self.assertEqual(drop(client), 0)

            # client receives RESET_STREAM again
            client._payload_received(client_receive_context(client), reset_stream_data)

            event = client.next_event()
            self.assertIsNone(event)

    def test_handle_retire_connection_id_frame(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(
                sequence_numbers(client._host_cids), [0, 1, 2, 3, 4, 5, 6, 7]
            )

            # client receives RETIRE_CONNECTION_ID
            client._handle_retire_connection_id_frame(
                client_receive_context(client),
                QuicFrameType.RETIRE_CONNECTION_ID,
                Buffer(data=b"\x02"),
            )
            self.assertEqual(
                sequence_numbers(client._host_cids), [0, 1, 3, 4, 5, 6, 7, 8]
            )

    def test_handle_retire_connection_id_frame_current_cid(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(
                sequence_numbers(client._host_cids), [0, 1, 2, 3, 4, 5, 6, 7]
            )

            # client receives RETIRE_CONNECTION_ID for the current CID
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_retire_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.RETIRE_CONNECTION_ID,
                    Buffer(data=b"\x00"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
            self.assertEqual(
                cm.exception.frame_type, QuicFrameType.RETIRE_CONNECTION_ID
            )
            self.assertEqual(
                cm.exception.reason_phrase, "Cannot retire current connection ID"
            )
            self.assertEqual(
                sequence_numbers(client._host_cids), [0, 1, 2, 3, 4, 5, 6, 7]
            )

    def test_handle_retire_connection_id_frame_invalid_sequence_number(self) -> None:
        with client_and_server() as (client, server):
            self.assertEqual(
                sequence_numbers(client._host_cids), [0, 1, 2, 3, 4, 5, 6, 7]
            )

            # client receives RETIRE_CONNECTION_ID
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_retire_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.RETIRE_CONNECTION_ID,
                    Buffer(data=b"\x08"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
            self.assertEqual(
                cm.exception.frame_type, QuicFrameType.RETIRE_CONNECTION_ID
            )
            self.assertEqual(
                cm.exception.reason_phrase, "Cannot retire unknown connection ID"
            )
            self.assertEqual(
                sequence_numbers(client._host_cids), [0, 1, 2, 3, 4, 5, 6, 7]
            )

    def test_handle_stop_sending_frame(self) -> None:
        with client_and_server() as (client, server):
            # client creates bidirectional stream 0
            client.send_stream_data(stream_id=0, data=b"hello")

            # client receives STOP_SENDING
            client._handle_stop_sending_frame(
                client_receive_context(client),
                QuicFrameType.STOP_SENDING,
                Buffer(data=b"\x00\x11"),
            )

            # check events
            self.assertEqual(type(client.next_event()), events.ProtocolNegotiated)
            self.assertEqual(type(client.next_event()), events.HandshakeCompleted)
            for i in range(7):
                self.assertEqual(type(client.next_event()), events.ConnectionIdIssued)

            event = client.next_event()
            assert isinstance(event, events.StopSendingReceived)
            self.assertEqual(event.stream_id, 0)
            self.assertEqual(event.error_code, 0x11)

            self.assertIsNone(client.next_event())

            # client receives another STOP_SENDING, which changes nothing
            client._handle_stop_sending_frame(
                client_receive_context(client),
                QuicFrameType.STOP_SENDING,
                Buffer(data=b"\x00\x12"),
            )
            self.assertIsNone(client.next_event())

    def test_handle_stop_sending_frame_after_fin(self) -> None:
        with client_and_server() as (client, server):
            client.send_stream_data(stream_id=0, data=b"hello", end_stream=True)
            consume_events(client)

            # The stream is reset, but the application already ended it.
            client._handle_stop_sending_frame(
                client_receive_context(client),
                QuicFrameType.STOP_SENDING,
                Buffer(data=b"\x00\x11"),
            )
            self.assertTrue(client._streams[0].sender.reset_pending)
            self.assertIsNone(client.next_event())

    def test_handle_stop_sending_frame_after_reset_stream(self) -> None:
        with client_and_server() as (client, server):
            client.send_stream_data(stream_id=0, data=b"hello")
            client.reset_stream(stream_id=0, error_code=7)
            consume_events(client)

            # The application already reset the stream.
            client._handle_stop_sending_frame(
                client_receive_context(client),
                QuicFrameType.STOP_SENDING,
                Buffer(data=b"\x00\x11"),
            )
            frame = client._streams[0].sender.get_reset_frame()
            self.assertEqual(frame.error_code, 7)
            self.assertIsNone(client.next_event())

    def test_handle_stop_sending_frame_after_reset_stream_at(self) -> None:
        with client_and_server(server_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            client.send_stream_data(0, b"abcdefgh")
            client.reset_stream_at(0, 7, 3)
            consume_events(client)
            stream = client._streams[0]

            # The RESET_STREAM keeps the error code of the RESET_STREAM_AT.
            for _ in range(2):
                client._handle_stop_sending_frame(
                    client_receive_context(client),
                    QuicFrameType.STOP_SENDING,
                    Buffer(data=b"\x00\x09"),
                )
            self.assertTrue(stream.sender.reset_pending)
            frame = stream.sender.get_reset_frame()
            self.assertEqual((frame.error_code, frame.reliable_size), (7, None))
            self.assertIsNone(client.next_event())

    def test_handle_stop_sending_frame_receive_only(self) -> None:
        with client_and_server() as (client, server):
            # server creates unidirectional stream 3
            server.send_stream_data(stream_id=3, data=b"hello")

            # client receives STOP_SENDING
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stop_sending_frame(
                    client_receive_context(client),
                    QuicFrameType.STOP_SENDING,
                    Buffer(data=b"\x03\x11"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_STATE_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.STOP_SENDING)
            self.assertEqual(cm.exception.reason_phrase, "Stream is receive-only")

    def test_handle_stream_frame_fin_below_received_data(self) -> None:
        stream_id = 1
        with client_and_server() as (client, server):
            # The client receives 8 bytes of data.
            client._handle_stream_frame(
                client_receive_context(client),
                QuicFrameType.STREAM_BASE | 6,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(0)
                    + encode_uint_var(8)
                    + b"01234567"
                ),
            )

            # The client receives FIN at offset 5.
            frame_type = QuicFrameType.STREAM_BASE | 7
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_frame(
                    client_receive_context(client),
                    frame_type,
                    Buffer(
                        data=encode_uint_var(stream_id)
                        + encode_uint_var(5)
                        + encode_uint_var(0)
                    ),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.FINAL_SIZE_ERROR)
            self.assertEqual(cm.exception.frame_type, frame_type)
            self.assertEqual(
                cm.exception.reason_phrase, "Data received beyond final size"
            )

    def test_handle_stream_frame_fin_only(self) -> None:
        frame_type = QuicFrameType.STREAM_BASE | 1
        with client_and_server() as (client, server):
            # The server receives FIN-only STREAM frames on 100 unidirectional
            # streams, which use no flow control credit.
            for i in range(100):
                server._handle_stream_frame(
                    client_receive_context(server),
                    frame_type,
                    Buffer(data=encode_uint_var(i * 4 + 2)),
                )
            consume_events(server)
            self.assertEqual(len(server._streams), 100)

            # The server discards the streams and lets the client open as many.
            self.assertEqual(drop(server), 1)
            self.assertEqual(server._streams, {})
            self.assertEqual(server._local_max_streams_uni.sent, 228)
            self.assertEqual(server._local_max_streams_uni.used, 100)
            self.assertEqual(server._local_max_streams_uni.value, 228)

            # The server receives a FIN-only STREAM frame on a discarded stream,
            # which is ignored.
            server._payload_received(
                client_receive_context(server),
                encode_uint_var(frame_type) + encode_uint_var(2),
            )
            self.assertIsNone(server.next_event())
            self.assertEqual(server._streams, {})

    def test_handle_stream_frame_final_size_error(self) -> None:
        with client_and_server() as (client, server):
            frame_type = QuicFrameType.STREAM_BASE | 7
            stream_id = 1

            # client receives FIN at offset 8
            client._handle_stream_frame(
                client_receive_context(client),
                frame_type,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(8)
                    + encode_uint_var(0)
                ),
            )

            # client receives FIN at offset 5
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_frame(
                    client_receive_context(client),
                    frame_type,
                    Buffer(
                        data=encode_uint_var(stream_id)
                        + encode_uint_var(5)
                        + encode_uint_var(0)
                    ),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.FINAL_SIZE_ERROR)
            self.assertEqual(cm.exception.frame_type, frame_type)
            self.assertEqual(cm.exception.reason_phrase, "Cannot change final size")

    def test_handle_stream_frame_opens_lower_streams(self) -> None:
        with client_and_server() as (client, server):
            consume_events(client)

            # The client receives a STREAM frame on unidirectional stream 11,
            # which also opens streams 3 and 7.
            client._handle_stream_frame(
                client_receive_context(client),
                QuicFrameType.STREAM_BASE,
                Buffer(data=encode_uint_var(11) + b"c"),
            )
            self.assertEqual(sorted(client._streams), [3, 7, 11])
            self.assertEqual(client._local_max_streams_uni.used, 3)
            self.assertEqual(
                client.next_event(),
                events.StreamDataReceived(data=b"c", end_stream=False, stream_id=11),
            )

            # The client receives a STREAM frame on stream 3.
            client._handle_stream_frame(
                client_receive_context(client),
                QuicFrameType.STREAM_BASE,
                Buffer(data=encode_uint_var(3) + b"a"),
            )
            self.assertEqual(sorted(client._streams), [3, 7, 11])
            self.assertEqual(client._local_max_streams_uni.used, 3)
            self.assertEqual(
                client.next_event(),
                events.StreamDataReceived(data=b"a", end_stream=False, stream_id=3),
            )

    def test_handle_stream_frame_over_largest_offset(self) -> None:
        with client_and_server() as (client, server):
            # client receives offset + length > 2^62 - 1
            frame_type = QuicFrameType.STREAM_BASE | 6
            stream_id = 1
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_frame(
                    client_receive_context(client),
                    frame_type,
                    Buffer(
                        data=encode_uint_var(stream_id)
                        + encode_uint_var(UINT_VAR_MAX)
                        + encode_uint_var(1)
                    ),
                )
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.FRAME_ENCODING_ERROR
            )
            self.assertEqual(cm.exception.frame_type, frame_type)
            self.assertEqual(
                cm.exception.reason_phrase, "offset + length cannot exceed 2^62 - 1"
            )

    def test_handle_stream_frame_over_max_data(self) -> None:
        with client_and_server() as (client, server):
            # artificially raise received data counter
            client._local_max_data.used = client._local_max_data.value

            # client receives STREAM frame
            frame_type = QuicFrameType.STREAM_BASE | 4
            stream_id = 1
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_frame(
                    client_receive_context(client),
                    frame_type,
                    Buffer(data=encode_uint_var(stream_id) + encode_uint_var(1)),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.FLOW_CONTROL_ERROR)
            self.assertEqual(cm.exception.frame_type, frame_type)
            self.assertEqual(cm.exception.reason_phrase, "Over connection data limit")

    def test_handle_stream_frame_over_max_stream_data(self) -> None:
        with client_and_server() as (client, server):
            # client receives STREAM frame
            frame_type = QuicFrameType.STREAM_BASE | 4
            stream_id = 1
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_frame(
                    client_receive_context(client),
                    frame_type,
                    Buffer(
                        data=encode_uint_var(stream_id)
                        + encode_uint_var(client._local_max_stream_data_bidi_remote + 1)
                    ),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.FLOW_CONTROL_ERROR)
            self.assertEqual(cm.exception.frame_type, frame_type)
            self.assertEqual(cm.exception.reason_phrase, "Over stream data limit")

    def test_handle_stream_frame_over_max_streams(self) -> None:
        with client_and_server() as (client, server):
            # client receives STREAM frame
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.STREAM_BASE,
                    Buffer(
                        data=encode_uint_var(client._local_max_stream_data_uni * 4 + 3)
                    ),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_LIMIT_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.STREAM_BASE)
            self.assertEqual(cm.exception.reason_phrase, "Too many streams open")

    def test_handle_stream_frame_over_max_streams_still_open(self) -> None:
        frame_type = QuicFrameType.STREAM_BASE
        with client_and_server() as (client, server):
            # The server receives zero-byte STREAM frames on 128 unidirectional
            # streams, which remain open.
            for i in range(128):
                server._handle_stream_frame(
                    client_receive_context(server),
                    frame_type,
                    Buffer(data=encode_uint_var(i * 4 + 2)),
                )
            self.assertEqual(len(server._streams), 128)

            # The server does not let the client open more streams.
            self.assertEqual(drop(server), 0)
            self.assertEqual(server._local_max_streams_uni.sent, 128)
            self.assertEqual(server._local_max_streams_uni.used, 128)
            self.assertEqual(server._local_max_streams_uni.value, 128)

            # The server receives a STREAM frame on one stream too many.
            with self.assertRaises(QuicConnectionError) as cm:
                server._handle_stream_frame(
                    client_receive_context(server),
                    frame_type,
                    Buffer(data=encode_uint_var(128 * 4 + 2)),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_LIMIT_ERROR)
            self.assertEqual(cm.exception.frame_type, frame_type)
            self.assertEqual(cm.exception.reason_phrase, "Too many streams open")

    def test_handle_stream_frame_send_only(self) -> None:
        with client_and_server() as (client, server):
            # client creates unidirectional stream 2
            client.send_stream_data(stream_id=2, data=b"hello")

            # client receives STREAM frame
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.STREAM_BASE,
                    Buffer(data=b"\x02"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_STATE_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.STREAM_BASE)
            self.assertEqual(cm.exception.reason_phrase, "Stream is send-only")

    def test_handle_stream_frame_too_many_ranges(self) -> None:
        with client_and_server() as (client, server):
            frame_type = QuicFrameType.STREAM_BASE | 6
            stream_id = 1

            # Client receives 1-byte STREAM frames with 1-byte gaps.
            with self.assertRaises(QuicConnectionError) as cm:
                for offset in range(1, 1001, 2):
                    client._handle_stream_frame(
                        client_receive_context(client),
                        frame_type,
                        Buffer(
                            data=encode_uint_var(stream_id)
                            + encode_uint_var(offset)
                            + encode_uint_var(1)
                            + b"x"
                        ),
                    )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.INTERNAL_ERROR)
            self.assertEqual(cm.exception.frame_type, frame_type)
            self.assertEqual(
                cm.exception.reason_phrase, "Too many gaps in received data"
            )
            self.assertEqual(len(client._streams[stream_id].receiver._chunks), 65)

    def test_handle_stream_frame_wrong_initiator(self) -> None:
        with client_and_server() as (client, server):
            # client receives STREAM frame
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.STREAM_BASE,
                    Buffer(data=b"\x00"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_STATE_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.STREAM_BASE)
            self.assertEqual(cm.exception.reason_phrase, "Wrong stream initiator")

    def test_handle_stream_data_blocked_frame(self) -> None:
        with client_and_server() as (client, server):
            # client creates bidirectional stream 0
            client.send_stream_data(stream_id=0, data=b"hello")

            # client receives STREAM_DATA_BLOCKED
            client._handle_stream_data_blocked_frame(
                client_receive_context(client),
                QuicFrameType.STREAM_DATA_BLOCKED,
                Buffer(data=b"\x00\x01"),
            )

    def test_handle_stream_data_blocked_frame_send_only(self) -> None:
        with client_and_server() as (client, server):
            # client creates unidirectional stream 2
            client.send_stream_data(stream_id=2, data=b"hello")

            # client receives STREAM_DATA_BLOCKED
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_stream_data_blocked_frame(
                    client_receive_context(client),
                    QuicFrameType.STREAM_DATA_BLOCKED,
                    Buffer(data=b"\x02\x01"),
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.STREAM_STATE_ERROR)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.STREAM_DATA_BLOCKED)
            self.assertEqual(cm.exception.reason_phrase, "Stream is send-only")

    def test_handle_streams_blocked_uni_frame(self) -> None:
        with client_and_server() as (client, server):
            # client receives STREAMS_BLOCKED_UNI: 0
            client._handle_streams_blocked_frame(
                client_receive_context(client),
                QuicFrameType.STREAMS_BLOCKED_UNI,
                Buffer(data=b"\x00"),
            )

            # client receives invalid STREAMS_BLOCKED_UNI
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_streams_blocked_frame(
                    client_receive_context(client),
                    QuicFrameType.STREAMS_BLOCKED_UNI,
                    Buffer(data=encode_uint_var(STREAM_COUNT_MAX + 1)),
                )
            self.assertEqual(
                cm.exception.error_code,
                QuicErrorCode.FRAME_ENCODING_ERROR,
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.STREAMS_BLOCKED_UNI)
            self.assertEqual(
                cm.exception.reason_phrase, "Maximum Streams cannot exceed 2^60"
            )

    def test_parse_transport_parameters(self) -> None:
        client = create_standalone_client(self)

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                original_destination_connection_id=client.original_destination_connection_id
            )
        )
        client._parse_transport_parameters(extensions)

    def test_parse_transport_parameters_idle_time(self) -> None:
        # Remote idle of 10s and local idle of 60s.
        client = create_standalone_client(self)
        extensions = transport_parameters_extensions(
            # Note the timeout parameter here is in milliseconds.
            QuicTransportParameters(
                original_destination_connection_id=client.original_destination_connection_id,
                max_idle_timeout=10000,
            )
        )
        client._apply_transport_parameters(
            client._parse_transport_parameters(extensions)
        )
        self.assertAlmostEqual(client._remote_max_idle_timeout, 10.0)
        self.assertAlmostEqual(client._idle_timeout(), 10.0)

        # Remote idle of 120s and local idle of 60s.
        client = create_standalone_client(self)
        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                original_destination_connection_id=client.original_destination_connection_id,
                max_idle_timeout=120000,
            )
        )
        client._apply_transport_parameters(
            client._parse_transport_parameters(extensions)
        )
        self.assertAlmostEqual(client._remote_max_idle_timeout, 120.0)
        self.assertAlmostEqual(client._idle_timeout(), 60.0)

        # Remote idle of 1ms and local idle of 60s.
        #
        # Very low values are clamped to 3 * PTO; we use the default initial RTT of 0.1
        # and since RTT is not initialized get_probe_timeout() will return 2 * the
        # initial RTT as the PTO, i.e. 0.2, so 3 * PTO == 0.6.
        client = create_standalone_client(self)
        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                original_destination_connection_id=client.original_destination_connection_id,
                max_idle_timeout=1,
            )
        )
        client._apply_transport_parameters(
            client._parse_transport_parameters(extensions)
        )
        self.assertAlmostEqual(client._remote_max_idle_timeout, 0.001)
        self.assertAlmostEqual(client._idle_timeout(), 0.6)

        # Remote idle of 0s, meaning no preference, and local idle of 60s.
        client = create_standalone_client(self)
        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                original_destination_connection_id=client.original_destination_connection_id,
                max_idle_timeout=0,
            )
        )
        client._apply_transport_parameters(
            client._parse_transport_parameters(extensions)
        )
        self.assertIsNone(client._remote_max_idle_timeout)
        self.assertAlmostEqual(client._idle_timeout(), 60.0)

    def test_parse_transport_parameters_malformed(self) -> None:
        client = create_standalone_client(self)

        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(
                [(tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS, b"0")]
            )
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(
            cm.exception.reason_phrase, "Could not parse QUIC transport parameters"
        )

    def test_parse_transport_parameters_with_bad_ack_delay_exponent(self) -> None:
        client = create_standalone_client(self)

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                ack_delay_exponent=21,
                original_destination_connection_id=client.original_destination_connection_id,
            )
        )
        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(cm.exception.reason_phrase, "ack_delay_exponent must be <= 20")

    def test_parse_transport_parameters_with_bad_active_connection_id_limit(
        self,
    ) -> None:
        client = create_standalone_client(self)

        for active_connection_id_limit in [0, 1]:
            extensions = transport_parameters_extensions(
                QuicTransportParameters(
                    active_connection_id_limit=active_connection_id_limit,
                    original_destination_connection_id=client.original_destination_connection_id,
                )
            )
            with self.assertRaises(QuicConnectionError) as cm:
                client._parse_transport_parameters(extensions)
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
            self.assertEqual(
                cm.exception.reason_phrase,
                "active_connection_id_limit must be no less than 2",
            )

    def test_parse_transport_parameters_with_bad_max_ack_delay(self) -> None:
        client = create_standalone_client(self)

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                max_ack_delay=2**14,
                original_destination_connection_id=client.original_destination_connection_id,
            )
        )
        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(cm.exception.reason_phrase, "max_ack_delay must be < 2^14")

    def test_parse_transport_parameters_with_bad_max_streams_bidi(self) -> None:
        client = create_standalone_client(self)

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                initial_max_streams_bidi=STREAM_COUNT_MAX + 1,
                original_destination_connection_id=client.original_destination_connection_id,
            )
        )
        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(
            cm.exception.reason_phrase, "initial_max_streams_bidi cannot exceed 2^60"
        )

    def test_parse_transport_parameters_with_bad_max_streams_uni(self) -> None:
        client = create_standalone_client(self)

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                initial_max_streams_uni=STREAM_COUNT_MAX + 1,
                original_destination_connection_id=client.original_destination_connection_id,
            )
        )
        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(
            cm.exception.reason_phrase, "initial_max_streams_uni cannot exceed 2^60"
        )

    def test_parse_transport_parameters_with_bad_max_udp_payload_size(self) -> None:
        client = create_standalone_client(self)

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                max_udp_payload_size=1199,
                original_destination_connection_id=client.original_destination_connection_id,
            )
        )
        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(
            cm.exception.reason_phrase, "max_udp_payload_size must be >= 1200"
        )

    def test_parse_transport_parameters_with_bad_reset_stream_at(self) -> None:
        client = create_standalone_client(self)

        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(
                [(tls.ExtensionType.QUIC_TRANSPORT_PARAMETERS, bytes.fromhex("1d0100"))]
            )
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )

    def test_parse_transport_parameters_with_bad_initial_source_connection_id(
        self,
    ) -> None:
        client = create_standalone_client(self)
        client._remote_initial_source_connection_id = bytes.fromhex("0011223344556677")

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                initial_source_connection_id=bytes.fromhex("1122334455667788"),
                original_destination_connection_id=client.original_destination_connection_id,
            )
        )
        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(
            cm.exception.reason_phrase, "initial_source_connection_id does not match"
        )

    def test_parse_transport_parameters_with_bad_version_information_1(self) -> None:
        server = create_standalone_server(self)
        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                version_information=QuicVersionInformation(
                    chosen_version=QuicProtocolVersion.VERSION_1,
                    available_versions=[QuicProtocolVersion.VERSION_2],
                )
            )
        )
        with self.assertRaises(QuicConnectionError) as cm:
            server._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(
            cm.exception.reason_phrase,
            "version_information's chosen_version is not included in "
            "available_versions",
        )

    def test_parse_transport_parameters_with_bad_version_information_2(self) -> None:
        server = create_standalone_server(self)
        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                version_information=QuicVersionInformation(
                    chosen_version=QuicProtocolVersion.VERSION_1,
                    available_versions=[
                        QuicProtocolVersion.VERSION_1,
                        QuicProtocolVersion.VERSION_2,
                    ],
                )
            )
        )
        server._crypto_packet_version = QuicProtocolVersion.VERSION_2
        with self.assertRaises(QuicConnectionError) as cm:
            server._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.VERSION_NEGOTIATION_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(
            cm.exception.reason_phrase,
            "version_information's chosen_version does not match the version in use",
        )

    def test_parse_transport_parameters_with_idle_timeout_from_session_ticket(
        self,
    ) -> None:
        client = create_standalone_client(self)

        # The session ticket has an idle timeout of 10s.
        client._apply_transport_parameters(
            client._parse_transport_parameters(
                transport_parameters_extensions(
                    QuicTransportParameters(max_idle_timeout=10000)
                ),
                from_session_ticket=True,
            ),
            from_session_ticket=True,
        )
        self.assertAlmostEqual(client._idle_timeout(), 10.0)

        # The handshake has none, so the local idle timeout of 60s applies.
        client._apply_transport_parameters(
            client._parse_transport_parameters(
                transport_parameters_extensions(
                    QuicTransportParameters(
                        original_destination_connection_id=client.original_destination_connection_id,
                    )
                )
            )
        )
        self.assertIsNone(client._remote_max_idle_timeout)
        self.assertAlmostEqual(client._idle_timeout(), 60.0)

    def test_parse_transport_parameters_with_preferred_address(self) -> None:
        client = create_standalone_client(self)
        client._remote_initial_source_connection_id = bytes(8)
        preferred_address = QuicPreferredAddress(
            ipv4_address=SERVER_PREFERRED_ADDR,
            ipv6_address=None,
            connection_id=b"\x01" * 8,
            stateless_reset_token=b"\x02" * 16,
        )

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                initial_source_connection_id=bytes(8),
                original_destination_connection_id=client.original_destination_connection_id,
                preferred_address=preferred_address,
            )
        )
        client._apply_transport_parameters(
            client._parse_transport_parameters(extensions)
        )
        self.assertEqual(client._remote_preferred_address, preferred_address)
        self.assertEqual(sequence_numbers(client._peer_cid_available), [1])
        self.assertEqual(client._peer_cid_available[0].cid, b"\x01" * 8)
        self.assertEqual(
            client._peer_cid_available[0].stateless_reset_token, b"\x02" * 16
        )
        self.assertIn(1, client._peer_cid_sequence_numbers)

    def test_parse_transport_parameters_with_preferred_address_and_empty_cid(
        self,
    ) -> None:
        client = create_standalone_client(self)
        client._remote_initial_source_connection_id = b""

        extensions = transport_parameters_extensions(
            QuicTransportParameters(
                initial_source_connection_id=b"",
                original_destination_connection_id=client.original_destination_connection_id,
                preferred_address=SERVER_PREFERRED_ADDRESS,
            )
        )
        with self.assertRaises(QuicConnectionError) as cm:
            client._parse_transport_parameters(extensions)
        self.assertEqual(
            cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
        )
        self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
        self.assertEqual(
            cm.exception.reason_phrase,
            "preferred_address is not allowed with a zero-length connection ID",
        )

    def test_parse_transport_parameters_with_preferred_address_from_session_ticket(
        self,
    ) -> None:
        client = create_standalone_client(self)

        extensions = transport_parameters_extensions(
            QuicTransportParameters(preferred_address=SERVER_PREFERRED_ADDRESS)
        )
        client._apply_transport_parameters(
            client._parse_transport_parameters(extensions, from_session_ticket=True),
            from_session_ticket=True,
        )
        self.assertIsNone(client._remote_preferred_address)
        self.assertEqual(client._peer_cid_available, [])

    def test_parse_transport_parameters_with_reset_stream_at_from_session_ticket(
        self,
    ) -> None:
        client = create_standalone_client(self)

        extensions = transport_parameters_extensions(
            QuicTransportParameters(reset_stream_at=True)
        )
        client._apply_transport_parameters(
            client._parse_transport_parameters(extensions, from_session_ticket=True),
            from_session_ticket=True,
        )
        self.assertTrue(client._remote_reset_stream_at)

    def test_parse_transport_parameters_with_server_only_parameter(self) -> None:
        server = create_standalone_server(self)
        for active_connection_id_limit in [0, 1]:
            extensions = transport_parameters_extensions(
                QuicTransportParameters(
                    active_connection_id_limit=active_connection_id_limit,
                    original_destination_connection_id=bytes(8),
                )
            )
            with self.assertRaises(QuicConnectionError) as cm:
                server._parse_transport_parameters(extensions)
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.TRANSPORT_PARAMETER_ERROR
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
            self.assertEqual(
                cm.exception.reason_phrase,
                "original_destination_connection_id is not allowed for clients",
            )

    def test_payload_received_empty(self) -> None:
        with client_and_server() as (client, server):
            # client receives empty payload
            with self.assertRaises(QuicConnectionError) as cm:
                client._payload_received(client_receive_context(client), b"")
            self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.PADDING)
            self.assertEqual(cm.exception.reason_phrase, "Packet contains no frames")

    def test_payload_received_padding_only(self) -> None:
        with client_and_server() as (client, server):
            # client receives padding only
            is_ack_eliciting, is_probing = client._payload_received(
                client_receive_context(client), b"\x00" * SMALLEST_MAX_DATAGRAM_SIZE
            )
            self.assertFalse(is_ack_eliciting)
            self.assertTrue(is_probing)

    def test_payload_received_malformed_frame_type(self) -> None:
        with client_and_server() as (client, server):
            # client receives a malformed frame type
            with self.assertRaises(QuicConnectionError) as cm:
                client._payload_received(client_receive_context(client), b"\xff")
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.FRAME_ENCODING_ERROR
            )
            self.assertEqual(cm.exception.frame_type, None)
            self.assertEqual(cm.exception.reason_phrase, "Malformed frame type")

    def test_payload_received_unknown_frame_type(self) -> None:
        with client_and_server() as (client, server):
            # client receives unknown frame type
            with self.assertRaises(QuicConnectionError) as cm:
                client._payload_received(client_receive_context(client), b"\x1f")
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.FRAME_ENCODING_ERROR
            )
            self.assertEqual(cm.exception.frame_type, 0x1F)
            self.assertEqual(cm.exception.reason_phrase, "Unknown frame type")

    def test_payload_received_unexpected_frame_type(self) -> None:
        with client_and_server() as (client, server):
            # client receives CRYPTO frame in 0-RTT
            with self.assertRaises(QuicConnectionError) as cm:
                client._payload_received(
                    client_receive_context(client, epoch=tls.Epoch.ZERO_RTT), b"\x06"
                )
            self.assertEqual(cm.exception.error_code, QuicErrorCode.PROTOCOL_VIOLATION)
            self.assertEqual(cm.exception.frame_type, QuicFrameType.CRYPTO)
            self.assertEqual(cm.exception.reason_phrase, "Unexpected frame type")

    def test_payload_received_malformed_frame(self) -> None:
        with client_and_server() as (client, server):
            # client receives malformed TRANSPORT_CLOSE frame
            with self.assertRaises(QuicConnectionError) as cm:
                client._payload_received(
                    client_receive_context(client), b"\x1c\x00\x01"
                )
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.FRAME_ENCODING_ERROR
            )
            self.assertEqual(cm.exception.frame_type, 0x1C)
            self.assertEqual(cm.exception.reason_phrase, "Failed to parse frame")

    def test_preferred_address(self) -> None:
        with client_and_server(
            handshake=False, server_patch=advertise_preferred_address
        ) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            while not client._handshake_confirmed:
                roundtrip(client, server)
            self.assertEqual(client._peer_cid.sequence_number, 0)

            # The client probes the preferred address with a padded PATH_CHALLENGE,
            # using the connection ID from the preferred address.
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertEqual(
                [addr for data, addr in datagrams],
                [SERVER_ADDR] * (len(datagrams) - 1) + [SERVER_PREFERRED_ADDR],
            )
            self.assertEqual(len(datagrams[-1][0]), 1200)
            self.assertEqual(
                [path.addr for path in client._network_paths],
                [SERVER_ADDR, SERVER_PREFERRED_ADDR],
            )
            self.assertFalse(client._network_paths[1].is_validated)
            self.assertEqual(
                client._network_paths[1].peer_cid.cid, server._host_cids[1].cid
            )

            # The server responds, and the client migrates to the preferred address.
            for data, addr in datagrams:
                server.receive_datagram(data, CLIENT_ADDR, now=time.time())
            receive_from(server, client, SERVER_ADDR)
            self.assertEqual(client.get_peer_address(), SERVER_PREFERRED_ADDR)
            self.assertTrue(client._network_paths[0].is_validated)
            self.assertEqual(client._peer_cid.sequence_number, 1)
            self.assertEqual(client._retire_connection_ids, [0])

            # Further datagrams are sent to the preferred address.
            client.send_stream_data(0, b"hello")
            self.assertEqual(
                set(receive_from(client, server, CLIENT_ADDR)),
                {SERVER_PREFERRED_ADDR},
            )

    def test_preferred_address_challenged_by_server(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS

            # The client's probe is lost.
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertEqual(datagrams[-1][1], SERVER_PREFERRED_ADDR)
            probe_cid = client._network_paths[1].peer_cid

            # The server challenges the client from its preferred address.
            server._network_paths[0].is_validated = False
            server._network_paths[0].local_challenge_sent = False
            server.send_ping(1)
            receive_from(server, client, SERVER_PREFERRED_ADDR)

            # The client responds on that path with a padded datagram, using the
            # connection ID reserved for it, but does not migrate.
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertEqual(
                [
                    (len(data), addr)
                    for data, addr in datagrams
                    if addr == SERVER_PREFERRED_ADDR
                ],
                [(1200, SERVER_PREFERRED_ADDR)],
            )
            log = client.configuration.quic_logger.to_dict()
            packet_sent = [
                event
                for event in log["traces"][0]["events"]
                if event["name"] == "quic:packet_sent"
            ][-1]
            self.assertEqual(
                [frame["frame_type"] for frame in packet_sent["data"]["frames"]],
                ["path_response", "padding"],
            )
            self.assertEqual(
                packet_sent["data"]["header"]["dcid"], dump_cid(probe_cid.cid)
            )
            self.assertEqual(client.get_peer_address(), SERVER_ADDR)

            # The response validates the server's path.
            for data, addr in datagrams:
                server.receive_datagram(data, CLIENT_ADDR, now=time.time())
            self.assertTrue(server._network_paths[0].is_validated)

    def test_preferred_address_challenged_from_original_address(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS
            roundtrip(client, server)
            self.assertEqual(client.get_peer_address(), SERVER_PREFERRED_ADDR)

            # The server challenges the client from its original address.
            server._network_paths[0].is_validated = False
            server._network_paths[0].local_challenge_sent = False
            server.send_ping(1)
            receive_from(server, client, SERVER_ADDR)

            # The client responds on that path with a padded datagram, but does not
            # challenge it, as the handshake validated it.
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertEqual(
                [(len(data), addr) for data, addr in datagrams if addr == SERVER_ADDR],
                [(1200, SERVER_ADDR)],
            )
            log = client.configuration.quic_logger.to_dict()
            packet_sent = [
                event
                for event in log["traces"][0]["events"]
                if event["name"] == "quic:packet_sent"
            ][-1]
            self.assertEqual(
                [frame["frame_type"] for frame in packet_sent["data"]["frames"]],
                ["path_response", "padding"],
            )
            original_path = client._network_paths[1]
            self.assertEqual(original_path.addr, SERVER_ADDR)
            self.assertEqual(
                packet_sent["data"]["header"]["dcid"],
                dump_cid(original_path.peer_cid.cid),
            )

            # The response validates the server's path, and the client stays on the
            # preferred address.
            for data, addr in datagrams:
                server.receive_datagram(data, CLIENT_ADDR, now=time.time())
            self.assertTrue(server._network_paths[0].is_validated)
            receive_from(server, client, SERVER_ADDR)
            self.assertEqual(client.get_peer_address(), SERVER_PREFERRED_ADDR)

    def test_preferred_address_challenged_with_amplification(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS
            drop(client)
            network_path = client._network_paths[1]

            # A small datagram carrying a PATH_CHALLENGE arrives from the
            # preferred address.
            network_path.remote_challenges.append(bytes(8))
            network_path.bytes_received = 100

            # The client does not respond beyond the anti-amplification limit.
            self.assertEqual(client.datagrams_to_send(now=time.time()), [])
            self.assertEqual(len(network_path.remote_challenges), 1)

            # Once more data is received, the response is padded within the limit.
            network_path.bytes_received += 450
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertEqual(
                [(len(data), addr) for data, addr in datagrams],
                [(450, SERVER_PREFERRED_ADDR)],
            )
            self.assertEqual(len(network_path.remote_challenges), 0)

    def test_preferred_address_connection_id_limit(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS
            drop(client)
            self.assertEqual(
                1 + len(client._peer_cid_available) + 1,
                client._local_active_connection_id_limit,
            )

            # The connection ID reserved for the probe counts toward the limit.
            with self.assertRaises(QuicConnectionError) as cm:
                client._handle_new_connection_id_frame(
                    client_receive_context(client),
                    QuicFrameType.NEW_CONNECTION_ID,
                    new_connection_id(sequence_number=8),
                )
            self.assertEqual(
                cm.exception.error_code, QuicErrorCode.CONNECTION_ID_LIMIT_ERROR
            )
            self.assertEqual(cm.exception.frame_type, QuicFrameType.NEW_CONNECTION_ID)
            self.assertEqual(
                cm.exception.reason_phrase, "Too many active connection IDs"
            )

    def test_preferred_address_disabled(self) -> None:
        with client_and_server(
            client_options={"migrate_to_preferred_address": False},
            handshake=False,
            server_patch=advertise_preferred_address,
        ) as (client, server):
            client.connect(SERVER_ADDR, now=time.time())
            while not client._handshake_confirmed:
                roundtrip(client, server)

            # The client does not probe the preferred address, but can still use
            # its connection ID.
            client.send_stream_data(0, b"hello")
            self.assertEqual(
                set(receive_from(client, server, CLIENT_ADDR)), {SERVER_ADDR}
            )
            self.assertEqual(len(client._network_paths), 1)
            self.assertEqual(client.get_peer_address(), SERVER_ADDR)
            self.assertEqual(client._peer_cid_available[0].sequence_number, 1)

    def test_preferred_address_not_probed_when_closing(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS

            client.close()
            self.assertEqual(
                set(addr for data, addr in client.datagrams_to_send(now=time.time())),
                {SERVER_ADDR},
            )
            self.assertEqual(len(client._network_paths), 1)

    def test_preferred_address_probe_lost(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS

            # The probe is lost.
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertEqual(datagrams[-1][1], SERVER_PREFERRED_ADDR)

            # The client stays on the original address and does not probe again.
            client.send_stream_data(0, b"hello")
            self.assertEqual(
                set(receive_from(client, server, CLIENT_ADDR)), {SERVER_ADDR}
            )
            self.assertEqual(client.get_peer_address(), SERVER_ADDR)
            self.assertEqual(client._peer_cid.sequence_number, 0)

    def test_preferred_address_receive_before_validation(self) -> None:
        with client_and_server() as (client, server):
            consume_events(client)
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS
            drop(client)

            # Data from the preferred address is accepted, but the client does not
            # switch to it before validating it.
            server.send_stream_data(3, b"hello")
            receive_from(server, client, SERVER_PREFERRED_ADDR)
            self.assertEqual(type(client.next_event()), events.StreamDataReceived)
            self.assertEqual(client.get_peer_address(), SERVER_ADDR)
            self.assertEqual(client._peer_cid.sequence_number, 0)

    def test_preferred_address_receive_from_original_address(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS
            roundtrip(client, server)
            self.assertEqual(client.get_peer_address(), SERVER_PREFERRED_ADDR)
            consume_events(client)

            # Data from the original address is accepted, and the client stays on
            # the preferred address.
            server.send_stream_data(3, b"hello")
            receive_from(server, client, SERVER_ADDR)
            self.assertEqual(type(client.next_event()), events.StreamDataReceived)
            self.assertEqual(client.get_peer_address(), SERVER_PREFERRED_ADDR)

    def test_preferred_address_retired_before_validation(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = SERVER_PREFERRED_ADDRESS
            datagrams = client.datagrams_to_send(now=time.time())
            self.assertEqual(client._network_paths[1].peer_cid.sequence_number, 1)

            # The server retires the connection ID reserved for the probe.
            client._handle_new_connection_id_frame(
                client_receive_context(client),
                QuicFrameType.NEW_CONNECTION_ID,
                new_connection_id(sequence_number=8, retire_prior_to=2),
            )
            self.assertIsNone(client._network_paths[1].peer_cid)
            self.assertIn(1, client._retire_connection_ids)

            # The path is validated, but the client does not migrate.
            for data, addr in datagrams:
                server.receive_datagram(data, CLIENT_ADDR, now=time.time())
            receive_from(server, client, SERVER_ADDR)
            self.assertTrue(client._network_paths[1].is_validated)
            self.assertEqual(client.get_peer_address(), SERVER_ADDR)
            self.assertEqual(client._peer_cid.sequence_number, 2)

    def test_preferred_address_selection(self) -> None:
        client = create_standalone_client(self)

        def preferred_address(
            ipv4_address: tuple[str, int] | None = None,
            ipv6_address: tuple[str, int] | None = None,
        ) -> QuicPreferredAddress:
            return QuicPreferredAddress(
                ipv4_address=ipv4_address,
                ipv6_address=ipv6_address,
                connection_id=bytes(8),
                stateless_reset_token=bytes(16),
            )

        dual_stack = preferred_address(
            ipv4_address=("3.4.5.6", 4433), ipv6_address=("2001:db8::1", 4433)
        )

        for description, current_addr, preferred, expected_addr in [
            ("ipv4", ("2.3.4.5", 4433), dual_stack, ("3.4.5.6", 4433)),
            (
                "ipv4-mapped",
                ("::ffff:2.3.4.5", 4433, 0, 0),
                dual_stack,
                ("::ffff:3.4.5.6", 4433, 0, 0),
            ),
            (
                "ipv6",
                ("2001:db8::2", 4433, 0, 0),
                dual_stack,
                ("2001:db8::1", 4433, 0, 0),
            ),
            ("ipv6 2-tuple", ("2001:db8::2", 4433), dual_stack, ("2001:db8::1", 4433)),
            (
                "loopback from loopback",
                ("127.0.0.1", 4433),
                preferred_address(ipv4_address=("127.0.0.2", 4433)),
                ("127.0.0.2", 4433),
            ),
            (
                "loopback from ipv4-mapped loopback",
                ("::ffff:127.0.0.1", 4433, 0, 0),
                preferred_address(ipv4_address=("127.0.0.2", 4433)),
                ("::ffff:127.0.0.2", 4433, 0, 0),
            ),
            (
                "missing family",
                ("2001:db8::2", 4433),
                preferred_address(ipv4_address=("3.4.5.6", 4433)),
                None,
            ),
            ("current address", ("3.4.5.6", 4433), dual_stack, None),
            ("unparsable current address", ("example.com", 4433), dual_stack, None),
            (
                "port 0",
                ("2.3.4.5", 4433),
                preferred_address(ipv4_address=("3.4.5.6", 0)),
                None,
            ),
            (
                "ipv4 multicast",
                ("2.3.4.5", 4433),
                preferred_address(ipv4_address=("224.0.0.1", 4433)),
                None,
            ),
            (
                "ipv6 multicast",
                ("2001:db8::2", 4433),
                preferred_address(ipv6_address=("ff02::1", 4433)),
                None,
            ),
            (
                "ipv4 broadcast",
                ("2.3.4.5", 4433),
                preferred_address(ipv4_address=("255.255.255.255", 4433)),
                None,
            ),
            (
                "ipv4 loopback",
                ("::ffff:2.3.4.5", 4433, 0, 0),
                preferred_address(ipv4_address=("127.0.0.1", 4433)),
                None,
            ),
            (
                "ipv6 loopback",
                ("2001:db8::2", 4433),
                preferred_address(ipv6_address=("::1", 4433)),
                None,
            ),
            (
                "ipv4-mapped ipv6",
                ("2001:db8::2", 4433),
                preferred_address(ipv6_address=("::ffff:3.4.5.6", 4433)),
                None,
            ),
        ]:
            with self.subTest(description):
                client._network_paths[0].addr = current_addr
                client._remote_preferred_address = preferred
                self.assertEqual(client._find_preferred_address(), expected_addr)

    def test_preferred_address_without_matching_family(self) -> None:
        with client_and_server() as (client, server):
            client._remote_preferred_address = QuicPreferredAddress(
                ipv4_address=None,
                ipv6_address=("2001:db8::1", 4433),
                connection_id=bytes(8),
                stateless_reset_token=bytes(16),
            )

            # The client has no IPv6 address to probe and stays where it is.
            client.send_stream_data(0, b"hello")
            self.assertEqual(
                set(receive_from(client, server, CLIENT_ADDR)), {SERVER_ADDR}
            )
            self.assertIsNone(client._remote_preferred_address)
            self.assertEqual(len(client._network_paths), 1)

    def test_send_max_data_blocked_by_cc(self) -> None:
        with client_and_server() as (client, server):
            # Check congestion control. We do not check the congestion
            # window too strictly as its exact value depends on the size
            # of our ACKs, which depends on the execution time.
            self.assertEqual(client._loss.bytes_in_flight, 0)
            self.assertGreaterEqual(client._loss.congestion_window, 13311)
            self.assertLessEqual(client._loss.congestion_window, 13379)

            # Artificially raise the consumed data counter.
            client._local_max_data_consumed = client._local_max_data.value
            self.assertEqual(server._remote_max_data, 1048576)

            # artificially raise bytes in flight
            client._loss._cc.bytes_in_flight = client._loss.congestion_window

            # MAX_DATA is not sent due to congestion control
            self.assertEqual(drop(client), 0)
            self.assertEqual(client._local_max_data.sent, 1048576)
            self.assertEqual(client._local_max_data.value, 3145728)

            # MAX_DATA is sent once congestion control allows it
            client._loss._cc.bytes_in_flight = 0
            roundtrip_until_done(client, server)
            self.assertEqual(client._local_max_data.sent, 3145728)
            self.assertEqual(server._remote_max_data, 3145728)

    def test_send_max_data_out_of_order(self) -> None:
        """
        Data received beyond a gap does not raise MAX_DATA or MAX_STREAM_DATA:
        credit follows the data delivered to the application (RFC 9000 section 4.1).
        """
        frame_type = QuicFrameType.STREAM_BASE | 6
        stream_id = 1
        with client_and_server() as (client, server):
            # Client receives one byte at the end of the stream's credit.
            client._handle_stream_frame(
                client_receive_context(client),
                frame_type,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(1048575)
                    + encode_uint_var(1)
                    + b"Z"
                ),
            )
            stream = client._streams[stream_id]
            self.assertEqual(client._local_max_data.used, 1048576)
            self.assertEqual(client._local_max_data_consumed, 0)

            # Client does not raise its limits.
            drop(client)
            self.assertEqual(client._local_max_data.value, 1048576)
            self.assertEqual(stream.max_stream_data_local, 1048576)

            # Client receives the data before the gap, and delivers it all.
            client._handle_stream_frame(
                client_receive_context(client),
                frame_type,
                Buffer(
                    data=encode_uint_var(stream_id)
                    + encode_uint_var(0)
                    + encode_uint_var(1048575)
                    + b"Z" * 1048575
                ),
            )
            self.assertEqual(client._local_max_data.used, 1048576)
            self.assertEqual(client._local_max_data_consumed, 1048576)

            # Client raises its limits from the delivered data.
            drop(client)
            self.assertEqual(client._local_max_data.value, 3145728)
            self.assertEqual(stream.max_stream_data_local, 3145728)

    def test_send_max_data_retransmit(self) -> None:
        with client_and_server() as (client, server):
            # Artificially raise the consumed data counter.
            client._local_max_data_consumed = client._local_max_data.value
            self.assertEqual(client._local_max_data.sent, 1048576)
            self.assertEqual(client._local_max_data.value, 1048576)
            self.assertEqual(server._remote_max_data, 1048576)

            # MAX_DATA is sent and lost
            self.assertEqual(drop(client), 1)
            self.assertEqual(client._local_max_data.sent, 3145728)
            self.assertEqual(client._local_max_data.value, 3145728)
            self.assertEqual(server._remote_max_data, 1048576)

            # MAX_DATA loss is detected
            client._on_connection_limit_delivery(
                QuicDeliveryState.LOST, client._local_max_data
            )
            self.assertEqual(client._local_max_data.sent, 0)
            self.assertEqual(client._local_max_data.value, 3145728)

            # MAX_DATA is retransmitted and acked
            roundtrip_until_done(client, server)
            self.assertEqual(client._local_max_data.sent, 3145728)
            self.assertEqual(client._local_max_data.value, 3145728)
            self.assertEqual(server._remote_max_data, 3145728)

    def test_send_max_data_window_limit(self) -> None:
        """
        The connection flow control window doubles each time MAX_DATA is raised,
        up to MAX_WINDOW_GROWTH times its configured size.
        """
        with client_and_server(client_options={"max_data": 1}) as (client, server):
            # Client creates bidirectional stream 0.
            stream = client._get_or_create_stream_for_send(stream_id=0)

            for window, max_data in ((2, 3), (4, 7), (8, 15), (16, 31), (16, 47)):
                # Client receives data up to the connection's limit, and delivers it.
                offset = stream.receiver.starting_offset()
                length = client._local_max_data.value - offset
                client._handle_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.STREAM_BASE | 6,
                    Buffer(
                        data=encode_uint_var(0)
                        + encode_uint_var(offset)
                        + encode_uint_var(length)
                        + bytes(length)
                    ),
                )

                # Client raises the connection's limit, not the stream's.
                drop(client)
                self.assertEqual(client._local_max_data_window, window)
                self.assertEqual(client._local_max_data.value, max_data)
                self.assertEqual(stream.max_stream_data_local, 1048576)

    def test_send_max_stream_data_after_fin(self) -> None:
        with client_and_server(client_options={"max_stream_data": 1000}) as (
            client,
            server,
        ):
            # The client opens bidirectional stream 0.
            client.send_stream_data(0, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))

            # The server sends data and FIN past half the client's limit.
            server.send_stream_data(0, b"Z" * 501, end_stream=True)
            self.assertEqual(roundtrip(server, client), (1, 1))

            # The client does not raise its limit.
            self.assertEqual(client._streams[0].max_stream_data_local, 1000)
            self.assertEqual(server._streams[0].max_stream_data_remote, 1000)

    def test_send_max_stream_data_after_reset(self) -> None:
        with client_and_server(client_options={"max_stream_data": 1000}) as (
            client,
            server,
        ):
            # The client opens bidirectional stream 0.
            client.send_stream_data(0, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))

            # The server sends data past half the client's limit, then resets the
            # stream before the client replies.
            server.send_stream_data(0, b"Z" * 501)
            self.assertEqual(transfer(server, client), 1)
            server.reset_stream(0, QuicErrorCode.NO_ERROR)
            self.assertEqual(roundtrip(server, client), (1, 1))

            # The client does not raise its limit.
            self.assertEqual(client._streams[0].max_stream_data_local, 1000)
            self.assertEqual(server._streams[0].max_stream_data_remote, 1000)

    def test_send_max_stream_data_after_reset_stream_at(self) -> None:
        with client_and_server(
            client_options={"max_stream_data": 1000, "reliable_stream_reset": True}
        ) as (client, server):
            # The client opens bidirectional stream 0.
            client.send_stream_data(0, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))

            # The server sends data in two datagrams, which are delayed, then
            # resets the stream with a reliable size covering all of it.
            server.send_stream_data(0, b"Z" * 600)
            first = server.datagrams_to_send(now=time.time())
            self.assertEqual(len(first), 1)
            server.send_stream_data(0, b"Z" * 200)
            second = server.datagrams_to_send(now=time.time())
            self.assertEqual(len(second), 1)
            server.reset_stream_at(0, QuicErrorCode.NO_ERROR, reliable_size=800)
            self.assertEqual(transfer(server, client), 1)

            # The client receives the first datagram, delivering data past half
            # its limit while reliable data is still missing.
            client.receive_datagram(first[0][0], SERVER_ADDR, now=time.time())
            self.assertEqual(transfer(client, server), 1)

            # The client does not raise its limit.
            self.assertEqual(client._streams[0].max_stream_data_local, 1000)
            self.assertEqual(server._streams[0].max_stream_data_remote, 1000)

            # The client receives the second datagram, completing the reliable data.
            client.receive_datagram(second[0][0], SERVER_ADDR, now=time.time())
            self.assertEqual(transfer(client, server), 1)
            self.assertEqual(client._streams[0].max_stream_data_local, 1000)

    def test_send_max_stream_data_retransmit(self) -> None:
        with client_and_server() as (client, server):
            # client creates bidirectional stream 0
            stream = client._get_or_create_stream_for_send(stream_id=0)
            client.send_stream_data(0, b"hello")
            self.assertEqual(stream.max_stream_data_local, 1048576)
            self.assertEqual(stream.max_stream_data_local_sent, 1048576)
            self.assertEqual(roundtrip(client, server), (1, 1))

            # server sends data, just before raising MAX_STREAM_DATA
            server.send_stream_data(0, b"Z" * 524288)  # 1048576 // 2
            for i in range(10):
                roundtrip(server, client)
            self.assertEqual(stream.max_stream_data_local, 1048576)
            self.assertEqual(stream.max_stream_data_local_sent, 1048576)

            # server sends one more byte
            server.send_stream_data(0, b"Z")
            self.assertEqual(transfer(server, client), 1)

            # MAX_STREAM_DATA is sent and lost
            self.assertEqual(drop(client), 1)
            self.assertEqual(stream.max_stream_data_local, 2621441)
            self.assertEqual(stream.max_stream_data_local_sent, 2621441)
            client._on_max_stream_data_delivery(QuicDeliveryState.LOST, stream)
            self.assertEqual(stream.max_stream_data_local, 2621441)
            self.assertEqual(stream.max_stream_data_local_sent, 0)

            # MAX_STREAM_DATA is retransmitted and acked
            roundtrip_until_done(client, server)
            self.assertEqual(stream.max_stream_data_local, 2621441)
            self.assertEqual(stream.max_stream_data_local_sent, 2621441)

    def test_send_max_stream_data_window_limit(self) -> None:
        """
        A stream's flow control window doubles each time MAX_STREAM_DATA is raised,
        up to MAX_WINDOW_GROWTH times its configured size.
        """
        with client_and_server(client_options={"max_stream_data": 1}) as (
            client,
            server,
        ):
            # Client creates bidirectional stream 0.
            stream = client._get_or_create_stream_for_send(stream_id=0)

            for window, max_stream_data in (
                (2, 3),
                (4, 7),
                (8, 15),
                (16, 31),
                (16, 47),
            ):
                # Client receives data up to the stream's limit, and delivers it.
                offset = stream.receiver.starting_offset()
                length = stream.max_stream_data_local - offset
                client._handle_stream_frame(
                    client_receive_context(client),
                    QuicFrameType.STREAM_BASE | 6,
                    Buffer(
                        data=encode_uint_var(0)
                        + encode_uint_var(offset)
                        + encode_uint_var(length)
                        + bytes(length)
                    ),
                )

                # Client raises the stream's limit, not the connection's.
                drop(client)
                self.assertEqual(stream.max_stream_data_local_window, window)
                self.assertEqual(stream.max_stream_data_local, max_stream_data)
                self.assertEqual(client._local_max_data.value, 1048576)

    def test_send_max_streams_retransmit(self) -> None:
        with client_and_server() as (client, server):
            # The client opens and closes 65 unidirectional streams.
            for i in range(65):
                client.send_stream_data(i * 4 + 2, b"", end_stream=True)
            self.assertEqual(transfer(client, server), 1)
            self.assertEqual(client._remote_max_streams_uni, 128)
            self.assertEqual(server._local_max_streams_uni.sent, 128)
            self.assertEqual(server._local_max_streams_uni.used, 65)
            self.assertEqual(server._local_max_streams_uni.value, 128)

            # The server discards the streams, then MAX_STREAMS is sent and lost.
            self.assertEqual(drop(server), 2)
            self.assertEqual(client._remote_max_streams_uni, 128)
            self.assertEqual(server._local_max_streams_uni.sent, 193)
            self.assertEqual(server._local_max_streams_uni.used, 65)
            self.assertEqual(server._local_max_streams_uni.value, 193)

            # MAX_STREAMS loss is detected.
            server._on_connection_limit_delivery(
                QuicDeliveryState.LOST, server._local_max_streams_uni
            )
            self.assertEqual(client._remote_max_streams_uni, 128)
            self.assertEqual(server._local_max_streams_uni.sent, 0)
            self.assertEqual(server._local_max_streams_uni.used, 65)
            self.assertEqual(server._local_max_streams_uni.value, 193)

            # MAX_STREAMS is retransmitted and acked.
            roundtrip_until_done(server, client)
            self.assertEqual(client._remote_max_streams_uni, 193)
            self.assertEqual(server._local_max_streams_uni.sent, 193)
            self.assertEqual(server._local_max_streams_uni.used, 65)
            self.assertEqual(server._local_max_streams_uni.value, 193)

    def test_send_ping(self) -> None:
        with client_and_server() as (client, server):
            consume_events(client)

            # client sends ping, server ACKs it
            client.send_ping(uid=12345)
            self.assertEqual(roundtrip(client, server), (1, 1))

            # check event
            event = client.next_event()
            assert isinstance(event, events.PingAcknowledged)
            self.assertEqual(event.uid, 12345)

    def test_send_ping_retransmit(self) -> None:
        with client_and_server() as (client, server):
            consume_events(client)

            # client sends another ping, PING is lost
            client.send_ping(uid=12345)
            self.assertEqual(drop(client), 1)

            # PING is retransmitted and acked
            client._on_ping_delivery(QuicDeliveryState.LOST, (12345,))
            self.assertEqual(roundtrip(client, server), (1, 1))

            # check event
            event = client.next_event()
            assert isinstance(event, events.PingAcknowledged)
            self.assertEqual(event.uid, 12345)

    def test_send_reset_stream(self) -> None:
        with client_and_server() as (client, server):
            # client creates bidirectional stream
            client.send_stream_data(0, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))

            # client resets stream
            client.reset_stream(0, QuicErrorCode.NO_ERROR)
            self.assertEqual(roundtrip(client, server), (1, 1))

    def test_send_reset_stream_after_reset_stream_at(self) -> None:
        # An unsent RESET_STREAM_AT commits nothing.
        with client_and_server(
            server_options={"max_stream_data": 2, "reliable_stream_reset": True}
        ) as (client, server):
            client.send_stream_data(0, b"abcdefgh")
            stream = client._streams[0]
            client.reset_stream_at(0, 7, 4)
            client.reset_stream(0, 7)
            roundtrip(client, server)
            self.assertFalse(stream.sender.reset_pending)
            self.assertEqual(server._streams[0].receiver._final_size, 0)
            self.assertEqual(client._remote_max_data_used, 0)

        # A sent RESET_STREAM_AT commits its final size, counted once.
        with client_and_server(
            server_options={"max_stream_data": 4, "reliable_stream_reset": True}
        ) as (client, server):
            client.send_stream_data(0, b"abcdefgh")
            stream = client._streams[0]
            client.reset_stream_at(0, 7, 4)
            roundtrip(client, server)
            self.assertFalse(stream.sender.reset_pending)
            client.reset_stream(0, 7)
            roundtrip(client, server)
            self.assertFalse(stream.sender.reset_pending)
            self.assertEqual(server._streams[0].receiver._final_size, 4)
            self.assertEqual(client._remote_max_data_used, 4)

    def test_send_reset_stream_at(self) -> None:
        with client_and_server(server_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            # Only the server advertised support, so only the client can send
            # RESET_STREAM_AT.
            self.assertTrue(client._remote_reset_stream_at)
            self.assertFalse(server._remote_reset_stream_at)
            client.send_stream_data(0, b"abcdefgh")
            client.reset_stream_at(0, 7, 3)
            with self.assertRaises(ConnectionStateError):
                server.reset_stream_at(0, 7, 3)
            consume_events(server)
            roundtrip(client, server)
            self.assertEventsEqual(
                server,
                [
                    events.StreamDataReceived(
                        data=b"abc", end_stream=False, stream_id=0
                    ),
                    events.StreamReset(error_code=7, stream_id=0),
                ],
            )

    def test_send_reset_stream_at_after_fin_acked(self) -> None:
        with client_and_server(server_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            client.send_stream_data(0, b"abc", end_stream=True)
            roundtrip(client, server)

            # The stream is finished, there is nothing to send.
            client.reset_stream_at(0, error_code=7, reliable_size=3)
            self.assertEqual(transfer(client, server), 0)

    def test_send_reset_stream_at_discarded_stream(self) -> None:
        with client_and_server(server_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            # The client sends data on unidirectional stream 2.
            client.send_stream_data(2, b"hello", end_stream=True)
            self.assertEqual(roundtrip(client, server), (1, 1))

            # The client discards the stream once all data is acknowledged.
            self.assertEqual(roundtrip(client, server), (0, 0))
            self.assertNotIn(2, client._streams)

            # The client resets the finished stream, which has no effect.
            client.reset_stream_at(2, QuicErrorCode.NO_ERROR, 0)
            self.assertNotIn(2, client._streams)
            self.assertEqual(roundtrip(client, server), (0, 0))

    def test_send_reset_stream_at_flow_control(self) -> None:
        # The stream's or the connection's limit defers the RESET_STREAM_AT, but
        # not the reliable data, which makes the server raise its limit.
        for name in ("max_data", "max_stream_data"):
            with (
                self.subTest(name=name),
                client_and_server(
                    server_options={name: 2, "reliable_stream_reset": True}
                ) as (client, server),
            ):
                consume_events(server)
                client.send_stream_data(0, b"abcdefgh")
                client.reset_stream_at(0, 7, 4)
                stream = client._streams[0]

                roundtrip(client, server)
                self.assertTrue(stream.sender.reset_pending)
                self.assertEventsEqual(
                    server,
                    [
                        events.StreamDataReceived(
                            data=b"ab", end_stream=False, stream_id=0
                        )
                    ],
                )

                roundtrip(client, server)
                self.assertFalse(stream.sender.reset_pending)
                self.assertEventsEqual(
                    server,
                    [
                        events.StreamDataReceived(
                            data=b"cd", end_stream=False, stream_id=0
                        ),
                        events.StreamReset(error_code=7, stream_id=0),
                    ],
                )
                self.assertEqual(client._remote_max_data_used, 4)

    def test_send_reset_stream_at_invalid(self) -> None:
        with client_and_server(server_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            client.send_stream_data(0, b"abcdefgh")
            client.reset_stream_at(0, 7, 4)
            with self.assertRaisesMessage(
                StreamStateError, "Cannot send data after the stream was reset"
            ):
                client.send_stream_data(0, b"more")
            with self.assertRaises(StreamStateError):
                client.reset_stream_at(0, 7, 5)
            with self.assertRaises(StreamStateError):
                client.reset_stream_at(0, 8, 4)
            client.reset_stream(0, 8)
            with self.assertRaises(StreamStateError):
                client.reset_stream_at(0, 7, 1)

    def test_send_reset_stream_at_not_supported(self) -> None:
        # The server did not advertise support.
        with client_and_server() as (client, server):
            with self.assertRaisesMessage(
                ConnectionStateError,
                "Cannot reset a stream reliably without peer support",
            ):
                client.reset_stream_at(0, 7, 0)
            self.assertNotIn(0, client._streams)

        # The handshake is not complete.
        with client_and_server(handshake=False) as (client, server):
            with self.assertRaisesMessage(
                ConnectionStateError,
                "Cannot reset a stream reliably before the handshake completes",
            ):
                client.reset_stream_at(0, 7, 0)

    def test_send_reset_stream_at_out_of_range(self) -> None:
        with client_and_server(server_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            for stream_id in (-4, UINT_VAR_MAX + 1):
                with self.subTest(stream_id=stream_id):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Stream ID must be between 0 and 2^62 - 1"
                    ):
                        client.reset_stream_at(stream_id, QuicErrorCode.NO_ERROR, 0)
            for error_code in (-1, UINT_VAR_MAX + 1):
                with self.subTest(error_code=error_code):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Error code must be between 0 and 2^62 - 1"
                    ):
                        client.reset_stream_at(0, error_code, 0)
            for reliable_size in (-1, UINT_VAR_MAX + 1):
                with self.subTest(reliable_size=reliable_size):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Reliable size must be between 0 and 2^62 - 1"
                    ):
                        client.reset_stream_at(0, QuicErrorCode.NO_ERROR, reliable_size)
            self.assertNotIn(0, client._streams)
            consume_events(server)

            # The largest error code is sent.
            client.reset_stream_at(0, UINT_VAR_MAX, 0)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertEventsEqual(
                server, [events.StreamReset(error_code=UINT_VAR_MAX, stream_id=0)]
            )

    def test_send_reset_stream_at_over_max_streams_bidi(self) -> None:
        with client_and_server(server_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            # The client opens as many streams as the server allows.
            for i in range(128):
                client.send_stream_data(i * 4, b"x")
            roundtrip_until_done(client, server)
            consume_events(server)

            # The next stream is blocked, so its data and RESET_STREAM_AT wait.
            stream_id = 128 * 4
            client.send_stream_data(stream_id, b"abc")
            client.reset_stream_at(stream_id, 7, 3)
            self.assertTrue(client._streams[stream_id].is_blocked)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertIsNone(server._close_event)
            self.assertIsNone(server.next_event())

            # Stream 0 closes, so the server lets the client open one more stream
            # and the data and RESET_STREAM_AT are sent.
            client.send_stream_data(0, b"", end_stream=True)
            roundtrip_until_done(client, server)
            server.send_stream_data(0, b"", end_stream=True)
            roundtrip_until_done(server, client)
            self.assertEventsEqual(
                server,
                [
                    events.StreamDataReceived(data=b"", end_stream=True, stream_id=0),
                    events.StreamDataReceived(
                        data=b"abc", end_stream=False, stream_id=stream_id
                    ),
                    events.StreamReset(error_code=7, stream_id=stream_id),
                ],
            )

    def test_send_reset_stream_at_qlog(self) -> None:
        with client_and_server(server_options={"reliable_stream_reset": True}) as (
            client,
            server,
        ):
            stream_id = client.get_next_available_stream_id()
            client.send_stream_data(stream_id, b"abcdefgh")
            roundtrip(client, server)
            client.reset_stream_at(stream_id, error_code=7, reliable_size=3)
            roundtrip(client, server)

            expected_frame = {
                "error": "unknown",
                "error_code": 7,
                "final_size": 8,
                "frame_type": "reset_stream_at",
                "reliable_size": 3,
                "stream_id": stream_id,
            }
            for connection, event_name in (
                (client, "quic:packet_sent"),
                (server, "quic:packet_received"),
            ):
                with self.subTest(event_name=event_name):
                    logger = connection.configuration.quic_logger
                    assert logger is not None
                    trace = logger.to_dict()["traces"][0]
                    reset_frames = [
                        frame
                        for event in trace["events"]
                        if event["name"] == event_name
                        for frame in event["data"]["frames"]
                        if frame["frame_type"].startswith("reset_stream")
                    ]
                    self.assertEqual(reset_frames, [expected_frame])

    def test_send_reset_stream_at_unsent_fin(self) -> None:
        # An unsent FIN does not block the reset, whatever the reliable size.
        reset: events.QuicEvent = events.StreamReset(error_code=7, stream_id=0)
        for reliable_size, expected in (
            (0, [reset]),
            (
                1,
                [
                    events.StreamDataReceived(data=b"a", end_stream=False, stream_id=0),
                    reset,
                ],
            ),
        ):
            with (
                self.subTest(reliable_size=reliable_size),
                client_and_server(
                    server_options={"max_stream_data": 4, "reliable_stream_reset": True}
                ) as (client, server),
            ):
                consume_events(server)
                client.send_stream_data(0, b"abcdefgh", end_stream=True)
                client.reset_stream_at(0, 7, reliable_size)
                roundtrip(client, server)
                roundtrip(server, client)
                self.assertEventsEqual(server, expected)
                self.assertTrue(client._streams[0].sender.is_finished)
                self.assertEqual(client._remote_max_data_used, reliable_size)

    def test_send_reset_stream_at_unsent_reliable_data(self) -> None:
        # The server never raises its limit of 4 bytes, so a reset to a reliable
        # size of 0 must not keep needing credit for the 8 bytes never sent.
        for stop_sending in (False, True):
            with (
                self.subTest(stop_sending=stop_sending),
                client_and_server(
                    server_options={"max_stream_data": 4, "reliable_stream_reset": True}
                ) as (client, server),
            ):
                consume_events(server)
                client.send_stream_data(0, b"abcdefgh")
                client.reset_stream_at(0, 7, 8)
                if stop_sending:
                    client._handle_stop_sending_frame(
                        client_receive_context(client),
                        QuicFrameType.STOP_SENDING,
                        Buffer(data=b"\x00\x09"),
                    )
                else:
                    client.reset_stream_at(0, 7, 0)
                roundtrip(client, server)
                roundtrip(server, client)
                self.assertEventsEqual(
                    server, [events.StreamReset(error_code=7, stream_id=0)]
                )
                self.assertTrue(client._streams[0].sender.is_finished)
                self.assertEqual(client._remote_max_data_used, 0)

    def test_send_reset_stream_out_of_range(self) -> None:
        with client_and_server() as (client, server):
            for stream_id in (-4, UINT_VAR_MAX + 1):
                with self.subTest(stream_id=stream_id):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Stream ID must be between 0 and 2^62 - 1"
                    ):
                        client.reset_stream(stream_id, QuicErrorCode.NO_ERROR)
            for error_code in (-1, UINT_VAR_MAX + 1):
                with self.subTest(error_code=error_code):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Error code must be between 0 and 2^62 - 1"
                    ):
                        client.reset_stream(0, error_code)
            self.assertNotIn(0, client._streams)
            consume_events(server)

            # The largest error code is sent.
            client.reset_stream(0, UINT_VAR_MAX)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertEventsEqual(
                server, [events.StreamReset(error_code=UINT_VAR_MAX, stream_id=0)]
            )

    def test_send_reset_stream_over_max_streams_bidi(self) -> None:
        with client_and_server() as (client, server):
            # The client opens as many streams as the server allows.
            for i in range(128):
                client.send_stream_data(i * 4, b"x")
            roundtrip_until_done(client, server)
            consume_events(server)

            # The next stream is blocked, so the RESET_STREAM waits.
            stream_id = 128 * 4
            client.reset_stream(stream_id, QuicErrorCode.INTERNAL_ERROR)
            self.assertTrue(client._streams[stream_id].is_blocked)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertIsNone(server._close_event)
            self.assertIsNone(server.next_event())

            # Stream 0 closes, so the server lets the client open one more stream
            # and the RESET_STREAM is sent.
            client.send_stream_data(0, b"", end_stream=True)
            roundtrip_until_done(client, server)
            server.send_stream_data(0, b"", end_stream=True)
            roundtrip_until_done(server, client)
            self.assertEventsEqual(
                server,
                [
                    events.StreamDataReceived(data=b"", end_stream=True, stream_id=0),
                    events.StreamReset(
                        error_code=QuicErrorCode.INTERNAL_ERROR, stream_id=stream_id
                    ),
                ],
            )

    def test_send_reset_stream_over_max_streams_uni(self) -> None:
        with client_and_server() as (client, server):
            # The client opens as many streams as the server allows.
            for i in range(128):
                client.send_stream_data(i * 4 + 2, b"x")
            roundtrip_until_done(client, server)
            consume_events(server)

            # The next stream is blocked, so the RESET_STREAM waits.
            stream_id = 128 * 4 + 2
            client.reset_stream(stream_id, QuicErrorCode.INTERNAL_ERROR)
            self.assertTrue(client._streams[stream_id].is_blocked)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertIsNone(server._close_event)
            self.assertIsNone(server.next_event())

            # Stream 2 closes, so the server lets the client open one more stream
            # and the RESET_STREAM is sent.
            client.send_stream_data(2, b"", end_stream=True)
            roundtrip_until_done(client, server)
            self.assertEventsEqual(
                server,
                [
                    events.StreamDataReceived(data=b"", end_stream=True, stream_id=2),
                    events.StreamReset(
                        error_code=QuicErrorCode.INTERNAL_ERROR, stream_id=stream_id
                    ),
                ],
            )

    def test_send_stop_sending(self) -> None:
        with client_and_server() as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)

            # client creates bidirectional stream
            client.send_stream_data(0, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))

            # client sends STOP_SENDING frame
            client.stop_stream(0, 0x11)
            self.assertEqual(roundtrip(client, server), (1, 1))

            # client receives STREAM_RESET frame, with the same error code
            event = client.next_event()
            assert isinstance(event, events.StreamReset)
            self.assertEqual(event.error_code, 0x11)
            self.assertEqual(event.stream_id, 0)

    def test_send_stop_sending_out_of_range(self) -> None:
        with client_and_server() as (client, server):
            client.send_stream_data(0, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))
            consume_events(server)

            for stream_id in (-4, UINT_VAR_MAX + 1):
                with self.subTest(stream_id=stream_id):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Stream ID must be between 0 and 2^62 - 1"
                    ):
                        client.stop_stream(stream_id, QuicErrorCode.NO_ERROR)
            for error_code in (-1, UINT_VAR_MAX + 1):
                with self.subTest(error_code=error_code):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Error code must be between 0 and 2^62 - 1"
                    ):
                        client.stop_stream(0, error_code)

            # The largest error code is sent.
            client.stop_stream(0, UINT_VAR_MAX)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertEventsEqual(
                server,
                [events.StopSendingReceived(error_code=UINT_VAR_MAX, stream_id=0)],
            )

    def test_send_stop_sending_over_max_streams_bidi(self) -> None:
        with client_and_server() as (client, server):
            # The client opens as many streams as the server allows.
            for i in range(128):
                client.send_stream_data(i * 4, b"x")
            roundtrip_until_done(client, server)
            consume_events(server)

            # The next stream is blocked, so the STOP_SENDING waits.
            stream_id = 128 * 4
            client.send_stream_data(stream_id, b"")
            client.stop_stream(stream_id, QuicErrorCode.INTERNAL_ERROR)
            self.assertTrue(client._streams[stream_id].is_blocked)
            self.assertEqual(roundtrip(client, server), (1, 1))
            self.assertIsNone(server._close_event)
            self.assertIsNone(server.next_event())

            # Stream 0 closes, so the server lets the client open one more stream
            # and the STOP_SENDING is sent.
            client.send_stream_data(0, b"", end_stream=True)
            roundtrip_until_done(client, server)
            server.send_stream_data(0, b"", end_stream=True)
            roundtrip_until_done(server, client)
            self.assertEventsEqual(
                server,
                [
                    events.StreamDataReceived(data=b"", end_stream=True, stream_id=0),
                    events.StopSendingReceived(
                        error_code=QuicErrorCode.INTERNAL_ERROR, stream_id=stream_id
                    ),
                ],
            )

    def test_send_stop_sending_uni_stream(self) -> None:
        with client_and_server() as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)

            # client sends STOP_SENDING frame
            with self.assertRaisesMessage(
                StreamTypeError,
                "Cannot stop receiving on a local-initiated unidirectional stream",
            ):
                client.stop_stream(2, QuicErrorCode.NO_ERROR)

    def test_send_stop_sending_unknown_stream(self) -> None:
        with client_and_server() as (client, server):
            # check handshake completed
            self.check_handshake(client=client, server=server)

            # client sends STOP_SENDING frame
            with self.assertRaisesMessage(
                StreamStateError, "Cannot stop receiving on an unknown stream"
            ):
                client.stop_stream(0, QuicErrorCode.NO_ERROR)

    def test_send_stream_data_before_connect_with_0rtt(self) -> None:
        """
        A stream opened before connecting with a session ticket is sent as 0-RTT
        data, once the ticket's transport parameters allow it.
        """
        client_ticket, ticket_store = self.create_session_ticket()

        with client_and_server(
            client_options={"session_ticket": client_ticket},
            handshake=False,
            server_kwargs={"session_ticket_fetcher": ticket_store.pop},
        ) as (client, server):
            now = 0.0
            client.send_stream_data(0, b"hello", end_stream=True)
            client.connect(SERVER_ADDR, now=now)

            # The server receives the stream with the client's first flight.
            for data, _ in client.datagrams_to_send(now=now):
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            self.assertEqual(
                [
                    event
                    for event in iter(server.next_event, None)
                    if isinstance(event, events.StreamDataReceived)
                ],
                [
                    events.StreamDataReceived(
                        data=b"hello", end_stream=True, stream_id=0
                    )
                ],
            )

    def test_send_stream_data_before_transport_parameters(self) -> None:
        """
        A stream opened before the peer's transport parameters arrive is sent as
        soon as they allow it, in the server's first flight.

        The asyncio server creates its protocol, which may open streams, before
        the connection receives the client's first Initial packet.
        """
        with client_and_server(handshake=False) as (client, server):
            now = 0.0
            client.connect(SERVER_ADDR, now=now)
            items = client.datagrams_to_send(now=now)

            # The server opens a stream before the client's transport parameters
            # arrive, and another one after.
            server.send_stream_data(3, b"before")
            for data, _ in items:
                server.receive_datagram(data, CLIENT_ADDR, now=now)
            server.send_stream_data(7, b"after")

            # The client receives both streams with the server's first flight.
            for data, _ in server.datagrams_to_send(now=now):
                client.receive_datagram(data, SERVER_ADDR, now=now)
            self.assertEqual(
                [
                    event
                    for event in iter(client.next_event, None)
                    if isinstance(event, events.StreamDataReceived)
                ],
                [
                    events.StreamDataReceived(
                        data=b"before", end_stream=False, stream_id=3
                    ),
                    events.StreamDataReceived(
                        data=b"after", end_stream=False, stream_id=7
                    ),
                ],
            )

    def test_send_stream_data_finished_stream(self) -> None:
        with client_and_server() as (client, server):
            # Client and server exchange data on bidirectional stream 0.
            client.send_stream_data(0, b"hello", end_stream=True)
            self.assertEqual(roundtrip(client, server), (1, 1))
            server.send_stream_data(0, b"world", end_stream=True)
            self.assertEqual(roundtrip(server, client), (1, 1))

            # The client discards the stream.
            self.assertEqual(roundtrip(client, server), (0, 0))
            self.assertNotIn(0, client._streams)

            # The client creates bidirectional stream 4.
            client.send_stream_data(4, b"hello")
            self.assertEqual(client.get_next_available_stream_id(), 8)

            # The client tries to send data on the finished stream.
            with self.assertRaisesMessage(
                StreamStateError, "Cannot send data on a finished stream"
            ):
                client.send_stream_data(0, b"hello")

            # The client resets and stops the finished stream, which has no effect.
            client.reset_stream(0, QuicErrorCode.NO_ERROR)
            client.stop_stream(0, QuicErrorCode.NO_ERROR)

            # The server stops the finished stream, which has no effect.
            self.assertNotIn(0, server._streams)
            server.stop_stream(0, QuicErrorCode.NO_ERROR)
            self.assertNotIn(0, server._streams)

            # The stream was not recreated.
            self.assertNotIn(0, client._streams)
            self.assertEqual(client.get_next_available_stream_id(), 8)

    def test_send_stream_data_finished_uni_stream(self) -> None:
        with client_and_server() as (client, server):
            # The client sends data on unidirectional stream 2.
            client.send_stream_data(2, b"hello", end_stream=True)
            self.assertEqual(roundtrip(client, server), (1, 1))

            # The client discards the stream once all data is acknowledged.
            self.assertEqual(roundtrip(client, server), (0, 0))
            self.assertNotIn(2, client._streams)

            # The client resets the finished stream, which has no effect.
            client.reset_stream(2, QuicErrorCode.NO_ERROR)
            self.assertNotIn(2, client._streams)
            self.assertEqual(roundtrip(client, server), (0, 0))

    def test_send_stream_data_out_of_range(self) -> None:
        with client_and_server() as (client, server):
            for stream_id in (-4, UINT_VAR_MAX + 1):
                with self.subTest(stream_id=stream_id):
                    with self.assertRaisesMessage(
                        OutOfRangeError, "Stream ID must be between 0 and 2^62 - 1"
                    ):
                        client.send_stream_data(stream_id, b"hello")
            self.assertEqual(client._streams, {})

    def test_send_stream_data_over_max_streams_bidi(self) -> None:
        with client_and_server() as (client, server):
            # create streams
            for i in range(128):
                stream_id = i * 4
                client.send_stream_data(stream_id, b"")
                self.assertFalse(client._streams[stream_id].is_blocked)
            self.assertEqual(len(client._streams_blocked_bidi), 0)
            self.assertEqual(len(client._streams_blocked_uni), 0)
            self.assertEqual(roundtrip(client, server), (0, 0))

            # create one too many -> STREAMS_BLOCKED
            stream_id = 128 * 4
            client.send_stream_data(stream_id, b"")
            self.assertTrue(client._streams[stream_id].is_blocked)
            self.assertEqual(len(client._streams_blocked_bidi), 1)
            self.assertEqual(len(client._streams_blocked_uni), 0)
            self.assertEqual(roundtrip(client, server), (1, 1))

            # peer raises max streams
            client._handle_max_streams_bidi_frame(
                client_receive_context(client),
                QuicFrameType.MAX_STREAMS_BIDI,
                Buffer(data=encode_uint_var(129)),
            )
            self.assertFalse(client._streams[stream_id].is_blocked)

    def test_send_stream_data_over_max_streams_uni(self) -> None:
        with client_and_server() as (client, server):
            # create streams
            for i in range(128):
                stream_id = i * 4 + 2
                client.send_stream_data(stream_id, b"")
                self.assertFalse(client._streams[stream_id].is_blocked)
            self.assertEqual(len(client._streams_blocked_bidi), 0)
            self.assertEqual(len(client._streams_blocked_uni), 0)
            self.assertEqual(roundtrip(client, server), (0, 0))

            # create one too many -> STREAMS_BLOCKED
            stream_id = 128 * 4 + 2
            client.send_stream_data(stream_id, b"")
            self.assertTrue(client._streams[stream_id].is_blocked)
            self.assertEqual(len(client._streams_blocked_bidi), 0)
            self.assertEqual(len(client._streams_blocked_uni), 1)
            self.assertEqual(roundtrip(client, server), (1, 1))

            # peer raises max streams
            client._handle_max_streams_uni_frame(
                client_receive_context(client),
                QuicFrameType.MAX_STREAMS_UNI,
                Buffer(data=encode_uint_var(129)),
            )
            self.assertFalse(client._streams[stream_id].is_blocked)

    def test_send_stream_data_peer_initiated(self) -> None:
        with client_and_server() as (client, server):
            # server creates bidirectional stream
            server.send_stream_data(1, b"hello")
            self.assertEqual(roundtrip(server, client), (1, 1))

            # server creates unidirectional stream
            server.send_stream_data(3, b"hello")
            self.assertEqual(roundtrip(server, client), (1, 1))

            # client creates bidirectional stream
            client.send_stream_data(0, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))

            # client sends data on server-initiated bidirectional stream
            client.send_stream_data(1, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))

            # client creates unidirectional stream
            client.send_stream_data(2, b"hello")
            self.assertEqual(roundtrip(client, server), (1, 1))

            # client tries to reset server-initiated unidirectional stream
            with self.assertRaisesMessage(
                StreamTypeError,
                "Cannot send data on peer-initiated unidirectional stream",
            ):
                client.reset_stream(3, QuicErrorCode.NO_ERROR)

            # client tries to reset unknown server-initiated bidirectional stream
            with self.assertRaisesMessage(
                StreamStateError, "Cannot send data on unknown peer-initiated stream"
            ):
                client.reset_stream(5, QuicErrorCode.NO_ERROR)

            # client tries to send data on server-initiated unidirectional stream
            with self.assertRaisesMessage(
                StreamTypeError,
                "Cannot send data on peer-initiated unidirectional stream",
            ):
                client.send_stream_data(3, b"hello")

            # client tries to send data on unknown server-initiated bidirectional stream
            with self.assertRaisesMessage(
                StreamStateError, "Cannot send data on unknown peer-initiated stream"
            ):
                client.send_stream_data(5, b"hello")

    def test_send_stream_data_round_robin(self) -> None:
        """
        Check a stream waiting for flow control credit is served before a stream
        which was idle when it started waiting.
        """
        with client_and_server() as (client, server):
            # Both streams are opened, then are idle.
            client.send_stream_data(0, b"hello")
            client.send_stream_data(4, b"hello")
            roundtrip_until_done(client, server)
            consume_events(server)

            # There is no connection credit left for stream 0.
            client._remote_max_data = client._remote_max_data_used
            client.send_stream_data(0, b"A" * 100)
            self.assertEqual(drop(client), 0)

            # Stream 4 also gets data, then there is credit for one of them.
            client.send_stream_data(4, b"B" * 100)
            client._remote_max_data += 100
            self.assertEqual(transfer(client, server), 1)
            self.assertEventsEqual(
                server,
                [
                    events.StreamDataReceived(
                        data=b"A" * 100, end_stream=False, stream_id=0
                    )
                ],
            )

    def test_send_stream_data_skipped_stream(self) -> None:
        with client_and_server() as (client, server):
            # The client creates bidirectional stream 8, skipping streams 0 and 4.
            client.send_stream_data(8, b"hello")
            self.assertEqual(client.get_next_available_stream_id(), 12)

            # The client tries to send data on a skipped stream.
            with self.assertRaisesMessage(
                StreamStateError, "Cannot send data on a finished stream"
            ):
                client.send_stream_data(0, b"hello")
            self.assertEqual(client.get_next_available_stream_id(), 12)

    def test_sent_packets_are_bounded(self) -> None:
        """
        Check a server which only receives data occasionally sends a PING, so that
        it does not have to track every ACK it sends (RFC 9000 section 13.2.4).
        """
        with client_and_server(
            client_options={"max_datagram_frame_size": 65536},
            server_options={"max_datagram_frame_size": 65536},
        ) as (client, server):
            space = server._spaces[tls.Epoch.ONE_RTT]
            self.assertEqual(len(space.sent_packets), 0)

            # The client acknowledges every 21st packet, as it contains a PING.
            for i in range(1, 211):
                client.send_datagram_frame(b"hello")
                self.assertEqual(roundtrip(client, server), (1, 1))
                self.assertEqual(len(space.sent_packets), i % 21 or 21)
                self.assertEqual(space.ack_eliciting_in_flight, int(i % 21 == 0))

                # The client's ACK reaches the server.
                if i % 21 == 0:
                    self.assertEqual(roundtrip(client, server), (1, 0))
                    self.assertEqual(len(space.sent_packets), 0)

    def test_sent_packets_not_acknowledged(self) -> None:
        """
        Check a server which only receives data does not track every ACK it sends
        when the client does not acknowledge any of them.
        """
        with client_and_server(
            client_options={"max_datagram_frame_size": 65536},
            server_options={"max_datagram_frame_size": 65536},
        ) as (client, server):
            space = server._spaces[tls.Epoch.ONE_RTT]
            self.assertEqual(len(space.sent_packets), 0)

            # Let the client send many packets which are not acknowledged.
            client._loss._cc.congestion_window = 100000

            # The server sends 529 ACKs and a PING, which the client does not
            # receive yet.
            delayed = []
            for _ in range(530):
                client.send_datagram_frame(b"hello")
                self.assertEqual(transfer(client, server), 1)
                delayed += server.datagrams_to_send(now=time.time())
            self.assertEqual(len(delayed), 530)
            self.assertEqual(len(space.sent_packets), 513)
            self.assertEqual(space.ack_eliciting_in_flight, 1)

            # The client acknowledges all the packets, including those the server
            # no longer tracks.
            for data, addr in delayed:
                client.receive_datagram(data, SERVER_ADDR, now=time.time())
            self.assertEqual(roundtrip(client, server), (1, 0))
            self.assertEqual(len(space.sent_packets), 0)

    def test_sent_packets_single_ping_in_flight(self) -> None:
        """
        Check a server which only receives data does not send another PING until
        the previous one is acknowledged, as it must not make all its ACKs
        ack-eliciting (RFC 9000 section 13.2.1).
        """
        with client_and_server(
            client_options={"max_datagram_frame_size": 65536},
            server_options={"max_datagram_frame_size": 65536},
        ) as (client, server):
            space = server._spaces[tls.Epoch.ONE_RTT]
            self.assertEqual(len(space.sent_packets), 0)

            # The server's packets are delayed, only one of them contains a PING.
            delayed = []
            for _ in range(50):
                client.send_datagram_frame(b"hello")
                self.assertEqual(transfer(client, server), 1)
                delayed += server.datagrams_to_send(now=time.time())
            self.assertEqual(len(delayed), 50)
            self.assertEqual(len(space.sent_packets), 50)
            self.assertEqual(space.ack_eliciting_in_flight, 1)

            # The client receives the packets and acknowledges them.
            for data, addr in delayed:
                client.receive_datagram(data, SERVER_ADDR, now=time.time())
            self.assertEqual(roundtrip(client, server), (1, 0))
            self.assertEqual(len(space.sent_packets), 0)

    def test_stream_direction(self) -> None:
        with client_and_server() as (client, server):
            for off in [0, 4, 8]:
                # Client-Initiated, Bidirectional
                self.assertTrue(client._stream_can_receive(off))
                self.assertTrue(client._stream_can_send(off))
                self.assertTrue(server._stream_can_receive(off))
                self.assertTrue(server._stream_can_send(off))

                # Server-Initiated, Bidirectional
                self.assertTrue(client._stream_can_receive(off + 1))
                self.assertTrue(client._stream_can_send(off + 1))
                self.assertTrue(server._stream_can_receive(off + 1))
                self.assertTrue(server._stream_can_send(off + 1))

                # Client-Initiated, Unidirectional
                self.assertFalse(client._stream_can_receive(off + 2))
                self.assertTrue(client._stream_can_send(off + 2))
                self.assertTrue(server._stream_can_receive(off + 2))
                self.assertFalse(server._stream_can_send(off + 2))

                # Server-Initiated, Unidirectional
                self.assertTrue(client._stream_can_receive(off + 3))
                self.assertFalse(client._stream_can_send(off + 3))
                self.assertFalse(server._stream_can_receive(off + 3))
                self.assertTrue(server._stream_can_send(off + 3))

    def test_version_negotiation_fail(self) -> None:
        client = create_standalone_client(self)

        # no common version, no retry
        client.receive_datagram(
            encode_quic_version_negotiation(
                source_cid=client._peer_cid.cid,
                destination_cid=client.host_cid,
                supported_versions=[0x1A2A3A4A],
            ),
            SERVER_ADDR,
            now=time.time(),
        )
        self.assertEqual(drop(client), 0)

        event = client.next_event()
        assert isinstance(event, events.ConnectionTerminated)
        self.assertEqual(event.error_code, QuicErrorCode.INTERNAL_ERROR)
        self.assertEqual(event.frame_type, QuicFrameType.PADDING)
        self.assertEqual(
            event.reason_phrase, "Could not find a common protocol version"
        )

    def test_version_negotiation_ignore(self) -> None:
        client = create_standalone_client(self)

        # version negotiation contains the client's version
        client.receive_datagram(
            encode_quic_version_negotiation(
                source_cid=client._peer_cid.cid,
                destination_cid=client.host_cid,
                supported_versions=[client._version],
            ),
            SERVER_ADDR,
            now=time.time(),
        )
        self.assertEqual(drop(client), 0)

    def test_version_negotiation_ignore_after_retry(self) -> None:
        """
        A client discards a Version Negotiation packet once it has processed a
        Retry packet (RFC 9000 section 6.2).
        """
        client = create_standalone_client(self)
        client.receive_datagram(
            encode_quic_retry(
                version=client._version,
                source_cid=bytes.fromhex("85abb547bf28be97"),
                destination_cid=client.host_cid,
                original_destination_cid=client._peer_cid.cid,
                retry_token=bytes(16),
            ),
            SERVER_ADDR,
            now=time.time(),
        )
        self.assertEqual(drop(client), 1)

        with self.assertPacketsDropped(client, ["rejected"]):
            client.receive_datagram(
                encode_quic_version_negotiation(
                    source_cid=client._peer_cid.cid,
                    destination_cid=client.host_cid,
                    supported_versions=[QuicProtocolVersion.VERSION_2],
                ),
                SERVER_ADDR,
                now=time.time(),
            )
        self.assertEqual(drop(client), 0)
        self.assertEqual(client._version, QuicProtocolVersion.VERSION_1)
        self.assertEvents(client, [])

    def test_version_negotiation_ignore_server(self) -> None:
        server = create_standalone_server(self)

        # Servers do not expect version negotiation packets.
        with self.assertPacketsDropped(server, ["rejected"]):
            server.receive_datagram(
                encode_quic_version_negotiation(
                    source_cid=server._peer_cid.cid,
                    destination_cid=server.host_cid,
                    supported_versions=[QuicProtocolVersion.VERSION_1],
                ),
                CLIENT_ADDR,
                now=time.time(),
            )

    def test_version_negotiation_ok(self) -> None:
        client = create_standalone_client(
            self,
            supported_versions=[
                QuicProtocolVersion.VERSION_1,
                0x1A2A3A4A,
            ],
        )

        # found a common version, retry
        client.receive_datagram(
            encode_quic_version_negotiation(
                source_cid=client._peer_cid.cid,
                destination_cid=client.host_cid,
                supported_versions=[0x1A2A3A4A],
            ),
            SERVER_ADDR,
            now=time.time(),
        )
        self.assertEqual(drop(client), 1)

    def test_write_connection_close_early(self) -> None:
        client = create_standalone_client(self)

        builder = QuicPacketBuilder(
            host_cid=client.host_cid,
            is_client=True,
            max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
            peer_cid=client._peer_cid.cid,
            version=client._version,
        )
        crypto = CryptoPair()
        crypto.setup_initial(client.host_cid, is_client=True, version=client._version)
        builder.start_packet(QuicPacketType.INITIAL, crypto)
        client._write_connection_close_frame(
            builder=builder,
            epoch=tls.Epoch.INITIAL,
            error_code=123,
            frame_type=None,
            reason_phrase="some reason",
        )

        self.assertEqual(
            builder.quic_logger_frames,
            [
                {
                    "error": "application_error",
                    "error_space": "transport",
                    "frame_type": "connection_close",
                    "reason": "",
                    "trigger_frame_type": QuicFrameType.PADDING,
                }
            ],
        )


class QuicNetworkPathTest(TestCase):
    def test_can_send(self) -> None:
        path = QuicNetworkPath(("1.2.3.4", 1234))
        self.assertFalse(path.is_validated)

        # initially, cannot send any data
        self.assertTrue(path.can_send(0))
        self.assertFalse(path.can_send(1))

        # receive some data
        path.bytes_received += 1
        self.assertTrue(path.can_send(0))
        self.assertTrue(path.can_send(1))
        self.assertTrue(path.can_send(2))
        self.assertTrue(path.can_send(3))
        self.assertFalse(path.can_send(4))

        # send some data
        path.bytes_sent += 3
        self.assertTrue(path.can_send(0))
        self.assertFalse(path.can_send(1))


class ReasonPhraseTest(TestCase):
    def test_truncate_reason_phrase(self) -> None:
        for reason_phrase, max_size, expected in [
            ("", 0, ""),
            ("goodbye", 7, "goodbye"),
            ("goodbye", 6, "goo…"),
            ("goodbye", 3, "…"),
            # There is no room for the ellipsis.
            ("goodbye", 2, ""),
            ("goodbye", 0, ""),
            # The frame itself does not fit.
            ("", -1, ""),
            ("goodbye", -1, ""),
            # Characters of 3 bytes are not split.
            ("€€€", 9, "€€€"),
            ("€€€", 8, "€…"),
            ("€€€", 6, "€…"),
            ("€€€", 5, "…"),
        ]:
            with self.subTest(reason_phrase=reason_phrase, max_size=max_size):
                self.assertEqual(
                    truncate_reason_phrase(reason_phrase, max_size=max_size), expected
                )


class StreamIdTest(TestCase):
    # The four stream types (RFC 9000 section 2.1).
    STREAM_TYPES = [
        # stream_id, client_initiated, unidirectional
        (0, True, False),
        (1, False, False),
        (2, True, True),
        (3, False, True),
        (4, True, False),
        (UINT_VAR_MAX, False, True),
    ]

    def test_stream_is_client_initiated(self) -> None:
        for stream_id, client_initiated, _ in self.STREAM_TYPES:
            with self.subTest(stream_id=stream_id):
                self.assertEqual(
                    stream_is_client_initiated(stream_id), client_initiated
                )

    def test_stream_is_unidirectional(self) -> None:
        for stream_id, _, unidirectional in self.STREAM_TYPES:
            with self.subTest(stream_id=stream_id):
                self.assertEqual(stream_is_unidirectional(stream_id), unidirectional)
