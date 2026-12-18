import asyncio
import contextlib
import errno
import random
import socket
import weakref
from array import array
from collections.abc import AsyncGenerator, Callable
from typing import Any
from unittest import skipIf
from unittest.mock import AsyncMock, MagicMock, patch

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol, QuicStreamHandler
from aioquic.asyncio.server import serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import NetworkAddress, QuicConnection
from aioquic.quic.events import (
    ConnectionTerminated,
    DatagramFrameReceived,
    QuicEvent,
    StopSendingReceived,
    StreamDataReceived,
)
from aioquic.quic.logger import QuicLogger
from aioquic.quic.packet import QuicErrorCode, encode_quic_version_negotiation
from aioquic.tls import SessionTicket
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .utils import (
    SERVER_CACERTFILE,
    SERVER_CERTFILE,
    SERVER_COMBINEDFILE,
    SERVER_KEYFILE,
    SKIP_TESTS,
    CertificatePrivateKey,
    TestCase,
    asynctest,
    generate_ec_certificate,
    generate_ed448_certificate,
    generate_ed25519_certificate,
    generate_rsa_certificate,
    load_cert_chain,
)

real_sendto = socket.socket.sendto

# Sockets whose last datagram was dropped.
dropped_sockets: weakref.WeakSet[socket.socket] = weakref.WeakSet()


def sendto_with_loss(
    self: socket.socket, data: bytes, addr: NetworkAddress | None = None
) -> None:
    """
    Simulate 25% packet loss, without dropping two datagrams in a row from the
    same socket.

    Unbounded loss can drop every probe or every acknowledgement until the PTO
    backoff exceeds the idle timeout, failing the test. Dropping one datagram
    in three after a delivered one keeps the overall loss rate at 25%.
    """
    if self in dropped_sockets or random.random() >= 1 / 3:
        dropped_sockets.discard(self)
        real_sendto(self, data, addr)
    else:
        dropped_sockets.add(self)


class IPv4OnlySocket(socket.socket):
    """
    A socket which refuses IPv6, as on systems without IPv6 support.
    """

    def __init__(self, family: int = -1, *args: Any, **kwargs: Any) -> None:
        if family == socket.AF_INET6:
            raise OSError(errno.EAFNOSUPPORT, "Address family not supported")
        super().__init__(family, *args, **kwargs)


class SessionTicketStore:
    def __init__(self) -> None:
        self.tickets: dict[bytes, SessionTicket] = {}

    def add(self, ticket: SessionTicket) -> None:
        self.tickets[ticket.ticket] = ticket

    def pop(self, label: bytes) -> SessionTicket | None:
        return self.tickets.pop(label, None)


def handle_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    async def serve() -> None:
        data = await reader.read()
        writer.write(bytes(reversed(data)))
        writer.write_eof()

    asyncio.ensure_future(serve())


class HighLevelTest(TestCase):
    def setUp(self) -> None:
        self.bogus_port = 1024
        self.server_host = "localhost"

    async def run_client(
        self,
        *,
        port: int,
        host: str | None = None,
        cadata: bytes | None = None,
        cafile: str | None = SERVER_CACERTFILE,
        configuration: QuicConfiguration | None = None,
        request: bytes | bytearray | memoryview = b"ping",
        **kwargs: Any,
    ) -> bytes:
        if host is None:
            host = self.server_host
        if configuration is None:
            configuration = QuicConfiguration(is_client=True)
        configuration.load_verify_locations(cadata=cadata, cafile=cafile)
        async with connect(host, port, configuration=configuration, **kwargs) as client:
            # waiting for connected when connected returns immediately
            await client.wait_connected()

            reader, writer = await client.create_stream()
            self.assertEqual(writer.can_write_eof(), True)
            self.assertEqual(writer.get_extra_info("stream_id"), 0)

            writer.write(request)
            writer.write_eof()

            response = await reader.read()

            # explicit no-op close to test that multiple closes are harmless.
            writer.close()

        # waiting for closed when closed returns immediately
        await client.wait_closed()

        return response

    @contextlib.asynccontextmanager
    async def run_client_and_server(
        self, stream_handler: QuicStreamHandler | None = None
    ) -> AsyncGenerator[tuple[QuicConnectionProtocol, QuicConnectionProtocol], None]:
        """
        Yield a connected client and the server's protocol for the connection.
        """
        server_protocols: list[QuicConnectionProtocol] = []

        def create_protocol(
            quic: QuicConnection, stream_handler: QuicStreamHandler | None = None
        ) -> QuicConnectionProtocol:
            protocol = QuicConnectionProtocol(quic, stream_handler=stream_handler)
            server_protocols.append(protocol)
            return protocol

        async with self.run_server(
            create_protocol=create_protocol, stream_handler=stream_handler
        ) as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                yield client, server_protocols[0]

    @contextlib.asynccontextmanager
    async def run_server(
        self,
        configuration: QuicConfiguration | None = None,
        host: str = "::",
        stream_handler: QuicStreamHandler | None = handle_stream,
        **kwargs: Any,
    ) -> AsyncGenerator[int, None]:
        if configuration is None:
            configuration = QuicConfiguration(is_client=False)
            load_cert_chain(configuration, SERVER_CERTFILE, SERVER_KEYFILE)
        server = await serve(
            host=host,
            port=0,
            configuration=configuration,
            stream_handler=stream_handler,
            **kwargs,
        )
        try:
            yield server._transport.get_extra_info("sockname")[1]
        finally:
            server.close()

    @asynctest
    async def test_connect_and_serve(self) -> None:
        async with self.run_server() as server_port:
            response = await self.run_client(port=server_port)
            self.assertEqual(response, b"gnip")

    @asynctest
    async def test_connect_and_serve_ipv4(self) -> None:
        certificate, private_key = generate_rsa_certificate(
            alternative_names=["localhost", "127.0.0.1"], common_name="localhost"
        )
        async with self.run_server(
            configuration=QuicConfiguration(
                certificate=certificate,
                private_key=private_key,
                is_client=False,
            ),
            host="0.0.0.0",
        ) as server_port:
            # Reaching an IPv4 server must not need IPv6 sockets.
            with patch("socket.socket", IPv4OnlySocket):
                response = await self.run_client(
                    cadata=certificate.public_bytes(serialization.Encoding.PEM),
                    cafile=None,
                    host="127.0.0.1",
                    port=server_port,
                )
            self.assertEqual(response, b"gnip")

    @asynctest
    async def test_connect_and_serve_ipv4_fallback(self) -> None:
        """
        Connect over IPv4 when the server's name resolves to IPv6 first, on a
        system without IPv6.
        """
        certificate, private_key = generate_rsa_certificate(
            alternative_names=["localhost"], common_name="localhost"
        )
        async with self.run_server(
            configuration=QuicConfiguration(
                certificate=certificate,
                private_key=private_key,
                is_client=False,
            ),
            host="0.0.0.0",
        ) as server_port:
            infos = [
                *socket.getaddrinfo("::1", server_port, type=socket.SOCK_DGRAM),
                *socket.getaddrinfo("127.0.0.1", server_port, type=socket.SOCK_DGRAM),
            ]
            with (
                patch.object(
                    asyncio.get_running_loop(),
                    "getaddrinfo",
                    AsyncMock(return_value=infos),
                ),
                patch("socket.socket", IPv4OnlySocket),
            ):
                response = await self.run_client(
                    cadata=certificate.public_bytes(serialization.Encoding.PEM),
                    cafile=None,
                    host="localhost",
                    port=server_port,
                )
            self.assertEqual(response, b"gnip")

    @skipIf("ipv6" in SKIP_TESTS, "Skipping IPv6 tests")
    @asynctest
    async def test_connect_and_serve_ipv6(self) -> None:
        certificate, private_key = generate_rsa_certificate(
            alternative_names=["localhost", "::1"], common_name="localhost"
        )
        async with self.run_server(
            configuration=QuicConfiguration(
                certificate=certificate,
                private_key=private_key,
                is_client=False,
            ),
            host="::",
        ) as server_port:
            response = await self.run_client(
                cadata=certificate.public_bytes(serialization.Encoding.PEM),
                cafile=None,
                host="::1",
                port=server_port,
            )
            self.assertEqual(response, b"gnip")

    async def _test_connect_and_serve_with_certificate(
        self, certificate: x509.Certificate, private_key: CertificatePrivateKey
    ) -> None:
        async with self.run_server(
            configuration=QuicConfiguration(
                certificate=certificate,
                private_key=private_key,
                is_client=False,
            )
        ) as server_port:
            response = await self.run_client(
                cadata=certificate.public_bytes(serialization.Encoding.PEM),
                cafile=None,
                port=server_port,
            )
            self.assertEqual(response, b"gnip")

    @asynctest
    async def test_connect_and_serve_with_ec_certificate(self) -> None:
        await self._test_connect_and_serve_with_certificate(
            *generate_ec_certificate(
                alternative_names=["localhost"], common_name="localhost"
            )
        )

    @asynctest
    async def test_connect_and_serve_with_ed25519_certificate(self) -> None:
        await self._test_connect_and_serve_with_certificate(
            *generate_ed25519_certificate(
                alternative_names=["localhost"], common_name="localhost"
            )
        )

    @skipIf("ed448" in SKIP_TESTS, "Skipping ed448 tests")
    @asynctest
    async def test_connect_and_serve_with_ed448_certificate(self) -> None:
        await self._test_connect_and_serve_with_certificate(
            *generate_ed448_certificate(
                alternative_names=["localhost"], common_name="localhost"
            )
        )

    @asynctest
    async def test_connect_and_serve_with_rsa_certificate(self) -> None:
        await self._test_connect_and_serve_with_certificate(
            *generate_rsa_certificate(
                alternative_names=["localhost"], common_name="localhost"
            )
        )

    @asynctest
    async def test_connect_and_serve_large(self) -> None:
        """
        Transfer enough data to require raising MAX_DATA and MAX_STREAM_DATA.
        """
        data = b"Z" * 2097152
        async with self.run_server() as server_port:
            response = await self.run_client(port=server_port, request=data)
            self.assertEqual(response, data)

    @asynctest
    async def test_connect_and_serve_memoryview(self) -> None:
        """
        Write a memoryview whose items are wider than one byte.
        """
        data = array("H", [1, 2, 3])
        async with self.run_server() as server_port:
            response = await self.run_client(port=server_port, request=memoryview(data))
            self.assertEqual(response, bytes(reversed(data.tobytes())))

    @asynctest
    async def test_connect_and_serve_without_client_configuration(self) -> None:
        async with self.run_server() as server_port:
            with self.assertRaises(ConnectionError):
                async with connect(self.server_host, server_port) as client:
                    await client.ping()

    @asynctest
    async def test_connect_and_serve_writelines(self) -> None:
        async with self.run_server() as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                reader, writer = await client.create_stream()
                assert writer.can_write_eof() is True

                writer.writelines([b"01234567", b"89012345"])
                writer.write_eof()

                response = await reader.read()
                self.assertEqual(response, b"5432109876543210")

    @asynctest
    async def test_connect_and_serve_unidirectional_stream(self) -> None:
        serve_task: asyncio.Future[asyncio.Future[None]] = (
            asyncio.get_running_loop().create_future()
        )

        def handle_unidirectional_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            async def serve() -> None:
                # the stream is receive-only, closing it must not send a FIN
                self.assertEqual(writer.can_write_eof(), False)
                self.assertEqual(await reader.read(), b"ping")
                writer.close()
                self.assertEqual(writer.is_closing(), True)

            serve_task.set_result(asyncio.ensure_future(serve()))

        async with self.run_server(
            stream_handler=handle_unidirectional_stream
        ) as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                reader, writer = await client.create_stream(is_unidirectional=True)
                self.assertEqual(writer.can_write_eof(), True)

                writer.write(b"ping")
                writer.write_eof()

                await (await serve_task)

    @skipIf("loss" in SKIP_TESTS, "Skipping loss tests")
    @patch("socket.socket.sendto", new_callable=lambda: sendto_with_loss)
    @asynctest
    async def test_connect_and_serve_with_packet_loss(
        self, mock_sendto: Callable[..., None]
    ) -> None:
        """
        This test ensures handshake success and stream data is successfully sent
        and received in the presence of packet loss (randomized 25% in each direction).
        """
        data = b"Z" * 65536

        server_configuration = QuicConfiguration(
            is_client=False, quic_logger=QuicLogger()
        )
        load_cert_chain(server_configuration, SERVER_CERTFILE, SERVER_KEYFILE)
        async with self.run_server(configuration=server_configuration) as server_port:
            response = await self.run_client(
                configuration=QuicConfiguration(
                    is_client=True, quic_logger=QuicLogger()
                ),
                port=server_port,
                request=data,
            )
        self.assertEqual(response, data)

    @asynctest
    async def test_connect_and_serve_with_session_ticket(self) -> None:
        client_ticket = None
        store = SessionTicketStore()

        def save_ticket(t: SessionTicket) -> None:
            nonlocal client_ticket
            client_ticket = t

        async with self.run_server(
            session_ticket_fetcher=store.pop, session_ticket_handler=store.add
        ) as server_port:
            # first request
            response = await self.run_client(
                port=server_port, session_ticket_handler=save_ticket
            )
            self.assertEqual(response, b"gnip")

            self.assertIsNotNone(client_ticket)

            # second request
            response = await self.run_client(
                configuration=QuicConfiguration(
                    is_client=True, session_ticket=client_ticket
                ),
                port=server_port,
            )
            self.assertEqual(response, b"gnip")

    @asynctest
    async def test_connect_and_serve_with_retry(self) -> None:
        async with self.run_server(retry=True) as server_port:
            response = await self.run_client(port=server_port)
            self.assertEqual(response, b"gnip")

    @asynctest
    async def test_connect_and_serve_with_retry_bad_original_destination_connection_id(
        self,
    ) -> None:
        """
        If the server's transport parameters do not have the correct
        original_destination_connection_id the connection must fail.
        """

        def create_protocol(
            quic: QuicConnection, stream_handler: QuicStreamHandler | None = None
        ) -> QuicConnectionProtocol:
            protocol = QuicConnectionProtocol(quic, stream_handler=stream_handler)
            protocol._quic._original_destination_connection_id = None
            return protocol

        async with self.run_server(
            create_protocol=create_protocol, retry=True
        ) as server_port:
            with self.assertRaises(ConnectionError):
                await self.run_client(port=server_port)

    @asynctest
    async def test_connect_and_serve_with_retry_bad_retry_source_connection_id(
        self,
    ) -> None:
        """
        If the server's transport parameters do not have the correct
        retry_source_connection_id the connection must fail.
        """

        def create_protocol(
            quic: QuicConnection, stream_handler: QuicStreamHandler | None = None
        ) -> QuicConnectionProtocol:
            protocol = QuicConnectionProtocol(quic, stream_handler=stream_handler)
            protocol._quic._retry_source_connection_id = None
            return protocol

        async with self.run_server(
            create_protocol=create_protocol, retry=True
        ) as server_port:
            with self.assertRaises(ConnectionError):
                await self.run_client(port=server_port)

    @patch("aioquic.quic.retry.QuicRetryTokenHandler.validate_token")
    @asynctest
    async def test_connect_and_serve_with_retry_bad_token(
        self, mock_validate: MagicMock
    ) -> None:
        """
        If the retry token is invalid, the server must close the connection
        with INVALID_TOKEN.
        """
        mock_validate.side_effect = ValueError("Decryption failed.")
        events = []

        class ClientProtocol(QuicConnectionProtocol):
            def quic_event_received(self, event: QuicEvent) -> None:
                if isinstance(event, ConnectionTerminated):
                    events.append(event)
                super().quic_event_received(event)

        async with self.run_server(retry=True) as server_port:
            with self.assertRaises(ConnectionError):
                await self.run_client(
                    configuration=QuicConfiguration(is_client=True, idle_timeout=4.0),
                    create_protocol=ClientProtocol,
                    port=server_port,
                )

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].error_code, QuicErrorCode.INVALID_TOKEN)

    @asynctest
    async def test_connect_and_serve_with_version_negotiation(self) -> None:
        async with self.run_server() as server_port:
            # force version negotiation
            configuration = QuicConfiguration(is_client=True, quic_logger=QuicLogger())
            configuration.supported_versions.insert(0, 0x1A2A3A4A)

            response = await self.run_client(
                configuration=configuration, port=server_port
            )
            self.assertEqual(response, b"gnip")

    @asynctest
    async def test_connect_timeout(self) -> None:
        with self.assertRaises(ConnectionError):
            await self.run_client(
                port=self.bogus_port,
                configuration=QuicConfiguration(is_client=True, idle_timeout=5),
            )

    @asynctest
    async def test_connect_timeout_no_wait_connected(self) -> None:
        with self.assertRaises(ConnectionError):
            configuration = QuicConfiguration(is_client=True, idle_timeout=5)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host,
                self.bogus_port,
                configuration=configuration,
                wait_connected=False,
            ) as client:
                await client.ping()

    @asynctest
    async def test_connect_unsupported_address_family(self) -> None:
        with patch("socket.socket", IPv4OnlySocket):
            with self.assertRaises(OSError) as cm:
                await self.run_client(host="::1", port=self.bogus_port)
        self.assertEqual(cm.exception.errno, errno.EAFNOSUPPORT)

    @asynctest
    async def test_connect_local_port(self) -> None:
        async with self.run_server() as server_port:
            response = await self.run_client(local_port=3456, port=server_port)
            self.assertEqual(response, b"gnip")

    @asynctest
    async def test_connect_local_port_bind(self) -> None:
        with self.assertRaises(OverflowError):
            await self.run_client(local_port=-1, port=self.bogus_port)

    @asynctest
    async def test_change_connection_id(self) -> None:
        async with self.run_server() as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                await client.ping()
                client.change_connection_id()
                await client.ping()

    @asynctest
    async def test_key_update(self) -> None:
        async with self.run_server() as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                await client.ping()
                client.request_key_update()
                await client.ping()

    @asynctest
    async def test_path_mtu_discovery(self) -> None:
        for supported, size in ((True, 1452), (False, 1200)):
            with (
                self.subTest(supported=supported),
                patch(
                    "aioquic.asyncio.client.prevent_fragmentation",
                    return_value=supported,
                ),
                patch(
                    "aioquic.asyncio.server.prevent_fragmentation",
                    return_value=supported,
                ),
            ):
                async with self.run_client_and_server() as (client, server):
                    # Leave time for both probes to be acknowledged.
                    for i in range(3):
                        await client.ping()
                        await server.ping()
                    self.assertEqual(client._quic._max_datagram_size, size)
                    self.assertEqual(server._quic._max_datagram_size, size)

    @asynctest
    async def test_ping(self) -> None:
        async with self.run_server() as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                await client.ping()
                await client.ping()

    @asynctest
    async def test_ping_parallel(self) -> None:
        async with self.run_server() as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                coros = [client.ping() for x in range(16)]
                await asyncio.gather(*coros)

    @asynctest
    async def test_quic_connection(self) -> None:
        async with self.run_server() as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                self.assertIsInstance(client.quic_connection, QuicConnection)
                self.assertIs(client.quic_connection.configuration, configuration)

    @asynctest
    async def test_server_receives_garbage(self) -> None:
        configuration = QuicConfiguration(is_client=False)
        load_cert_chain(configuration, SERVER_CERTFILE, SERVER_KEYFILE)
        server = await serve(
            host=self.server_host,
            port=0,
            configuration=configuration,
        )
        server.datagram_received(bytes.fromhex("c00000000080"), ("1.2.3.4", 1234))
        server.close()

    @asynctest
    async def test_server_does_not_reply_to_version_negotiation_packet(self) -> None:
        """
        The server must not reply to an incoming Version Negotiation packet
        with another one. A Version Negotiation packet's version field is
        always 0, which is never a supported version, so without an
        explicit exclusion the server would reflect it back, and two
        servers with spoofed source addresses could loop forever.
        """
        configuration = QuicConfiguration(is_client=False)
        load_cert_chain(configuration, SERVER_CERTFILE, SERVER_KEYFILE)
        server = await serve(
            host=self.server_host,
            port=0,
            configuration=configuration,
        )
        vn_packet = encode_quic_version_negotiation(
            source_cid=b"\x08" * 8,
            destination_cid=b"\x08" * 8,
            supported_versions=[0x00000001],
        )
        with patch.object(server._transport, "sendto") as mock_sendto:
            server.datagram_received(vn_packet, ("1.2.3.4", 1234))
        mock_sendto.assert_not_called()
        server.close()

    @asynctest
    async def test_stream_abort(self) -> None:
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            server_reader, server_writer = await server_streams.get()

            server_writer.transport.abort()
            self.assertEqual(server_writer.is_closing(), True)

            # Aborting again before the client answers sends nothing more.
            with (
                patch.object(server._quic, "reset_stream") as mock_reset_stream,
                patch.object(server._quic, "stop_stream") as mock_stop_stream,
            ):
                server_writer.transport.abort()
            mock_reset_stream.assert_not_called()
            mock_stop_stream.assert_not_called()

            await asyncio.wait_for(server_writer.wait_closed(), 1)
            self.assertEqual(await server_reader.read(), b"ping")

            # The server ignores data sent before the client learns of the abort.
            client_writer.write(b"more")

            with self.assertRaisesMessage(
                ConnectionResetError, "Stream 0 reset by peer with error code 0"
            ):
                await asyncio.wait_for(client_reader.read(), 1)
            message = "Stream 0 stopped by peer with error code 0"
            with self.assertRaisesMessage(ConnectionResetError, message):
                await asyncio.wait_for(client_writer.wait_closed(), 1)

            # As on TCP, writes are discarded and drain() tells why.
            client_writer.write(b"again")
            with self.assertRaisesMessage(ConnectionResetError, message):
                await client_writer.drain()

            await client.ping()
            self.assertEqual(server_streams.qsize(), 0)
            self.assertEqual(client._adapters, {})
            self.assertEqual(server._adapters, {})

            # Aborting again or ending the stream has no effect.
            server_writer.transport.abort()
            server_writer.write_eof()

    @asynctest
    async def test_stream_abort_half_closed(self) -> None:
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            # A stream the server can only read from is only stopped.
            client_reader, client_writer = await client.create_stream(
                is_unidirectional=True
            )
            client_writer.write(b"ping")
            server_reader, server_writer = await server_streams.get()
            server_writer.transport.abort()
            with self.assertRaisesMessage(
                ConnectionResetError, "Stream 2 stopped by peer with error code 0"
            ):
                await asyncio.wait_for(client_writer.wait_closed(), 1)

            # A stream the client finished is only reset.
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            client_writer.write_eof()
            server_reader, server_writer = await server_streams.get()
            self.assertEqual(await server_reader.read(), b"ping")
            server_writer.transport.abort()
            self.assertNotIn(0, server._adapters)
            with self.assertRaisesMessage(
                ConnectionResetError, "Stream 0 reset by peer with error code 0"
            ):
                await asyncio.wait_for(client_reader.read(), 1)

            # A stream the server finished is still stopped.
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            server_reader, server_writer = await server_streams.get()
            server_writer.write_eof()
            server_writer.transport.abort()
            with self.assertRaisesMessage(
                ConnectionResetError, "Stream 4 stopped by peer with error code 0"
            ):
                await asyncio.wait_for(client_writer.wait_closed(), 1)

            await client.ping()
            self.assertEqual(client._adapters, {})
            self.assertEqual(server._adapters, {})

    @asynctest
    async def test_stream_connection_closed(self) -> None:
        server_streams: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.append((reader, writer))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            aborted_client_reader, aborted_client_writer = await client.create_stream()
            aborted_client_writer.write(b"ping")
            aborted_client_writer.transport.abort()
            await client.ping()

            client.close()
            await client.wait_closed()

            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await client_reader.read()
            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await asyncio.wait_for(client_writer.wait_closed(), 1)

            # As on TCP, writes are discarded and drain() tells why.
            client_writer.write(b"more")
            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await client_writer.drain()
            client_writer.close()
            client_writer.transport.abort()

            # The stream aborted before the connection closed just ends.
            self.assertEqual(await aborted_client_reader.read(), b"")

    @asynctest
    async def test_stream_connection_closing(self) -> None:
        async with self.run_client_and_server() as (client, server):
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            client.close()

            # Until the connection is closed, writes are discarded and drain()
            # tells why, as on TCP.
            self.assertEqual(client_writer.is_closing(), True)
            client_writer.write(b"more")
            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await client_writer.drain()

            # Closing the stream cannot succeed either, and writing after
            # closing it is still a mistake.
            client_writer.close()
            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await asyncio.wait_for(client_writer.wait_closed(), 1)
            with self.assertRaisesMessage(
                RuntimeError, "Cannot write to a closed stream"
            ):
                client_writer.write(b"again")

            await client.wait_closed()
            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await client_reader.read()

    @asynctest
    async def test_stream_create_after_close(self) -> None:
        async with self.run_client_and_server() as (client, server):
            client.close()
            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await client.create_stream()

            await client.wait_closed()
            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await client.create_stream()
            self.assertEqual(client._adapters, {})

    @asynctest
    async def test_stream_create_reserves_id(self) -> None:
        async with self.run_client_and_server() as (client, server):
            first_reader, first_writer = await client.create_stream()
            second_reader, second_writer = await client.create_stream()
            self.assertEqual(first_writer.get_extra_info("stream_id"), 0)
            self.assertEqual(second_writer.get_extra_info("stream_id"), 4)
            self.assertEqual(list(client._adapters), [0, 4])

            # Aborting one stream leaves the other alone.
            first_writer.transport.abort()
            self.assertEqual(second_writer.is_closing(), False)
            first_writer.close()
            second_writer.close()

    @asynctest
    async def test_stream_extra_info(self) -> None:
        async with self.run_client_and_server() as (client, server):
            client_reader, client_writer = await client.create_stream()
            self.assertEqual(client_writer.get_extra_info("stream_id"), 0)
            self.assertEqual(client_writer.get_extra_info("peername", "none"), "none")
            client_writer.close()

    @asynctest
    async def test_stream_handled_by_subclass(self) -> None:
        server_protocols: list[QuicConnectionProtocol] = []

        class EchoProtocol(QuicConnectionProtocol):
            """
            Reply to streams without a stream handler, passing events on to the
            base class.
            """

            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self._received: dict[int, bytes] = {}
                server_protocols.append(self)

            def quic_event_received(self, event: QuicEvent) -> None:
                super().quic_event_received(event)
                if isinstance(event, StreamDataReceived):
                    data = self._received.get(event.stream_id, b"") + event.data
                    self._received[event.stream_id] = data
                    if event.end_stream:
                        self.quic_connection.send_stream_data(
                            event.stream_id, bytes(reversed(data)), end_stream=True
                        )

        # The base class leaves the streams alone, so the subclass's reply is
        # neither cut short nor refused.
        request = bytes(range(256)) * 100
        async with self.run_server(
            create_protocol=EchoProtocol, stream_handler=None
        ) as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                client_reader, client_writer = await client.create_stream()
                client_writer.write(request)
                client_writer.write_eof()
                self.assertEqual(await client_reader.read(), bytes(reversed(request)))
                self.assertEqual(server_protocols[0]._adapters, {})

    @asynctest
    async def test_stream_handler_not_called_for_own_streams(self) -> None:
        client_streams: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []

        def handle_client_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            client_streams.append((reader, writer))

        server_tasks: list[asyncio.Task[None]] = []

        def handle_server_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            async def serve() -> None:
                writer.write(await reader.read())
                writer.close()

            server_tasks.append(asyncio.create_task(serve()))

        async with self.run_server(stream_handler=handle_server_stream) as server_port:
            configuration = QuicConfiguration(is_client=True)
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host,
                server_port,
                configuration=configuration,
                stream_handler=handle_client_stream,
            ) as client:
                # The client opens a stream without the asyncio stream API, and
                # the server's reply does not reach the client's handler.
                quic = client.quic_connection
                stream_id = quic.get_next_available_stream_id()
                quic.send_stream_data(stream_id, b"ping", end_stream=True)
                client.transmit()
                await asyncio.gather(*server_tasks)
                await client.ping()
                self.assertEqual(len(server_tasks), 1)
                self.assertEqual(client_streams, [])
                self.assertEqual(client._adapters, {})

    @asynctest
    async def test_stream_receive_only_writer(self) -> None:
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter, bool]
        ] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer, writer.is_closing()))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            client_reader, client_writer = await client.create_stream(
                is_unidirectional=True
            )
            client_writer.write(b"ping")
            client_writer.write_eof()
            server_reader, server_writer, closing = await server_streams.get()

            # Nothing can be sent on the stream, so the writer starts closed.
            self.assertEqual(closing, True)
            await asyncio.wait_for(server_writer.wait_closed(), 1)
            server_writer.write_eof()
            server_writer.close()
            with self.assertRaisesMessage(
                RuntimeError, "Cannot write to a closed stream"
            ):
                server_writer.write(b"pong")
            self.assertEqual(await server_reader.read(), b"ping")
            self.assertEqual(server._adapters, {})

    @asynctest
    async def test_stream_released_after_both_parts_end(self) -> None:
        server_tasks: list[asyncio.Task[None]] = []

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            async def serve() -> None:
                data = await reader.read()
                if writer.can_write_eof():
                    writer.write(bytes(reversed(data)))
                writer.close()

            server_tasks.append(asyncio.create_task(serve()))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            client_writer.write_eof()
            self.assertEqual(await client_reader.read(), b"gnip")

            client_reader, client_writer = await client.create_stream(
                is_unidirectional=True
            )
            client_writer.write(b"ping")
            client_writer.write_eof()

            await asyncio.gather(*server_tasks)
            await client.ping()
            self.assertEqual(len(server_tasks), 2)
            self.assertEqual(client._adapters, {})
            self.assertEqual(server._adapters, {})

    @asynctest
    async def test_stream_reset_before_data(self) -> None:
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            # The client resets a stream without sending any data on it.
            quic = client.quic_connection
            stream_id = quic.get_next_available_stream_id()
            quic.reset_stream(stream_id=stream_id, error_code=7)
            client.transmit()

            # The handler still gets the stream, so the server can end its part.
            server_reader, server_writer = await asyncio.wait_for(
                server_streams.get(), 1
            )
            with self.assertRaisesMessage(
                ConnectionResetError, "Stream 0 reset by peer with error code 7"
            ):
                await server_reader.read()
            server_writer.write(b"pong")
            server_writer.write_eof()
            await server.ping()
            await client.ping()
            self.assertEqual(server._adapters, {})
            self.assertNotIn(stream_id, server.quic_connection._streams)

    @asynctest
    async def test_stream_reset_by_peer(self) -> None:
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            server_reader, server_writer = await server_streams.get()

            client._quic.reset_stream(stream_id=0, error_code=7)
            client.transmit()
            with self.assertRaisesMessage(
                ConnectionResetError, "Stream 0 reset by peer with error code 7"
            ):
                await asyncio.wait_for(server_reader.read(), 1)

            # The server can still reply.
            server_writer.write(b"pong")
            await server_writer.drain()
            server_writer.write_eof()
            self.assertEqual(await client_reader.read(), b"pong")
            await server.ping()
            self.assertEqual(server._adapters, {})

    @asynctest
    async def test_stream_stopped_after_closing(self) -> None:
        """
        A stop which arrives with an event whose handler closes the connection and
        the stream does not change the error the stream reports.
        """
        stopped = asyncio.get_running_loop().create_future()
        server_streams: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []

        class ClosingProtocol(QuicConnectionProtocol):
            """
            Close the connection, then the stream, when a datagram arrives.
            """

            def quic_event_received(self, event: QuicEvent) -> None:
                super().quic_event_received(event)
                if isinstance(event, DatagramFrameReceived):
                    self.close()
                    server_streams[0][1].write_eof()
                elif isinstance(event, StopSendingReceived):
                    stopped.set_result(None)

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.append((reader, writer))

        server_configuration = QuicConfiguration(
            is_client=False, max_datagram_frame_size=65536
        )
        load_cert_chain(server_configuration, SERVER_CERTFILE, SERVER_KEYFILE)
        async with self.run_server(
            configuration=server_configuration,
            create_protocol=ClosingProtocol,
            stream_handler=handle_stream,
        ) as server_port:
            configuration = QuicConfiguration(
                is_client=True, max_datagram_frame_size=65536
            )
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                client_reader, client_writer = await client.create_stream()
                client_writer.write(b"ping")
                await client.ping()
                server_reader, server_writer = server_streams[0]

                # QUIC sends the datagram before the STOP_SENDING, so the server
                # closes the stream before it handles the stop.
                client.quic_connection.send_datagram_frame(b"close")
                client.quic_connection.stop_stream(stream_id=0, error_code=5)
                client.transmit()
                await asyncio.wait_for(stopped, 1)

                with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                    await server_writer.drain()
                with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                    await server_writer.wait_closed()

    @asynctest
    async def test_stream_stopped_after_finished(self) -> None:
        """
        A stream stopped once both its parts ended is not passed to the stream
        handler again.
        """
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            client_writer.write_eof()
            server_reader, server_writer = await server_streams.get()
            self.assertEqual(await server_reader.read(), b"ping")

            # The server ends its part of the stream, which releases the stream,
            # but QUIC still has to send the data and the end of the stream.
            server_writer.write(b"pong")
            server_writer.write_eof()
            self.assertEqual(server._adapters, {})

            # The client stops the stream before the server's data arrives.
            client.quic_connection.stop_stream(stream_id=0, error_code=5)
            client.transmit()
            await server.ping()
            self.assertEqual(server_streams.empty(), True)
            self.assertEqual(server._adapters, {})

    @asynctest
    async def test_stream_stopped_before_data(self) -> None:
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer))
            # The stop is already known, so the data is discarded.
            writer.write(b"banner")

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            # QUIC sends STOP_SENDING before the stream's first data, so the
            # server learns of the stream through the stop.
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            client.quic_connection.stop_stream(stream_id=0, error_code=5)
            client.transmit()
            server_reader, server_writer = await server_streams.get()

            message = "Stream 0 stopped by peer with error code 5"
            server_writer.write(b"pong")
            with self.assertRaisesMessage(ConnectionResetError, message):
                await server_writer.drain()
            with self.assertRaisesMessage(ConnectionResetError, message):
                await asyncio.wait_for(server_writer.wait_closed(), 1)
            self.assertEqual(server_writer.is_closing(), True)
            server_writer.close()

            # The server can still read the client's data.
            client_writer.write_eof()
            self.assertEqual(await server_reader.read(), b"ping")
            await server.ping()
            self.assertEqual(server._adapters, {})

    @asynctest
    async def test_stream_stopped_before_data_and_finished(self) -> None:
        """
        A stream stopped before its first data is still reported as stopped when
        QUIC discards it before its data reaches the server.
        """
        server_protocols: list[QuicConnectionProtocol] = []
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.Queue()

        class DatagramEchoProtocol(QuicConnectionProtocol):
            """
            Echo datagrams, transmitting straight away.
            """

            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                server_protocols.append(self)

            def quic_event_received(self, event: QuicEvent) -> None:
                super().quic_event_received(event)
                if isinstance(event, DatagramFrameReceived):
                    self.quic_connection.send_datagram_frame(event.data)
                    self.transmit()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer))

        server_configuration = QuicConfiguration(
            is_client=False, max_datagram_frame_size=65536
        )
        load_cert_chain(server_configuration, SERVER_CERTFILE, SERVER_KEYFILE)
        async with self.run_server(
            configuration=server_configuration,
            create_protocol=DatagramEchoProtocol,
            stream_handler=handle_stream,
        ) as server_port:
            configuration = QuicConfiguration(
                is_client=True, max_datagram_frame_size=65536
            )
            configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
            async with connect(
                self.server_host, server_port, configuration=configuration
            ) as client:
                server = server_protocols[0]

                # The client stops the stream before sending any data.
                client_reader, client_writer = await client.create_stream()
                client.quic_connection.send_stream_data(0, b"")
                client.quic_connection.stop_stream(stream_id=0, error_code=5)
                client.transmit()

                # Once the client acknowledges the reset, its data and the end of
                # the stream finish the stream. A datagram sent with them is
                # handled first, and its echo makes QUIC discard the stream
                # before its data reaches the server.
                await server.ping()
                client_writer.write(b"ping")
                client_writer.write_eof()
                client.quic_connection.send_datagram_frame(b"hello")
                client.transmit()
                server_reader, server_writer = await server_streams.get()

                message = "Stream 0 stopped by peer with error code 5"
                server_writer.write(b"pong")
                with self.assertRaisesMessage(ConnectionResetError, message):
                    await server_writer.drain()
                with self.assertRaisesMessage(ConnectionResetError, message):
                    await asyncio.wait_for(server_writer.wait_closed(), 1)
                self.assertEqual(server_writer.is_closing(), True)
                server_writer.close()

                # The server can still read the client's data.
                self.assertEqual(await server_reader.read(), b"ping")
                self.assertEqual(server._adapters, {})

    @asynctest
    async def test_stream_stopped_by_peer(self) -> None:
        server_streams: asyncio.Queue[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_streams.put_nowait((reader, writer))

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            server_reader, server_writer = await server_streams.get()

            server._quic.stop_stream(stream_id=0, error_code=9)
            server.transmit()
            message = "Stream 0 stopped by peer with error code 9"
            with self.assertRaisesMessage(ConnectionResetError, message):
                await asyncio.wait_for(client_writer.wait_closed(), 1)
            self.assertEqual(client_writer.is_closing(), True)

            # As on TCP, writes are discarded and drain() tells why.
            client_writer.write(b"more")
            with self.assertRaisesMessage(ConnectionResetError, message):
                await client_writer.drain()
            client_writer.write_eof()
            client_writer.close()

            # The client can still read the server's reply.
            server_writer.write(b"pong")
            server_writer.write_eof()
            self.assertEqual(await client_reader.read(), b"pong")

            # Once the client has ended the stream, a stop changes nothing.
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            client_writer.write_eof()
            server_reader, server_writer = await server_streams.get()
            server._quic.stop_stream(stream_id=4, error_code=9)
            server.transmit()
            await server.ping()
            client_writer.write_eof()

            server_writer.write(b"pong")
            server_writer.write_eof()
            self.assertEqual(await client_reader.read(), b"pong")
            await client.ping()
            self.assertEqual(client._adapters, {})

    @asynctest
    async def test_stream_unidirectional_read(self) -> None:
        async with self.run_client_and_server() as (client, server):
            client_reader, client_writer = await client.create_stream(
                is_unidirectional=True
            )

            # Nothing is ever received on a stream the client can only send on.
            self.assertEqual(await asyncio.wait_for(client_reader.read(), 1), b"")
            self.assertEqual(client_reader.at_eof(), True)
            client_writer.close()

    @asynctest
    async def test_stream_wait_closed(self) -> None:
        server_writers: asyncio.Queue[asyncio.StreamWriter] = asyncio.Queue()

        def handle_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            server_writers.put_nowait(writer)

        async with self.run_client_and_server(stream_handler=handle_stream) as (
            client,
            server,
        ):
            # Closing a stream we can write to.
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            client_writer.close()
            await asyncio.wait_for(client_writer.wait_closed(), 1)

            # Closing a stream we can only read from.
            client_reader, client_writer = await client.create_stream(
                is_unidirectional=True
            )
            client_writer.write(b"ping")
            client_writer.close()
            (await server_writers.get()).close()  # The first stream.
            server_writer = await server_writers.get()
            self.assertEqual(server_writer.can_write_eof(), False)
            server_writer.close()
            await asyncio.wait_for(server_writer.wait_closed(), 1)

            # Leaving a stream open until the connection ends.
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            server_writer = await server_writers.get()
            client.close()
            await client.wait_closed()
            with self.assertRaisesMessage(ConnectionError, "Connection closed"):
                await asyncio.wait_for(client_writer.wait_closed(), 1)
            self.assertEqual(client_writer.is_closing(), True)
            server_writer.close()

    @asynctest
    async def test_stream_without_stream_handler(self) -> None:
        async with self.run_client_and_server() as (client, server):
            for is_unidirectional in (False, True):
                client_reader, client_writer = await client.create_stream(
                    is_unidirectional=is_unidirectional
                )
                client_writer.write(b"ping")
                client_writer.write_eof()

            # Resetting or stopping a stream the server ignores.
            client_reader, client_writer = await client.create_stream()
            client_writer.write(b"ping")
            await client.ping()
            client._quic.stop_stream(stream_id=4, error_code=7)
            client._quic.reset_stream(stream_id=4, error_code=7)
            client.transmit()
            await client.ping()

            # The server ignores the streams, and does not keep their data.
            self.assertEqual(server._adapters, {})

    @asynctest
    async def test_stream_write_after_close(self) -> None:
        async with self.run_client_and_server() as (client, server):
            closers: dict[str, Callable[[asyncio.StreamWriter], None]] = {
                "abort": lambda writer: writer.transport.abort(),
                "close": lambda writer: writer.close(),
                "write_eof": lambda writer: writer.write_eof(),
            }
            for name, close in closers.items():
                with self.subTest(name=name):
                    client_reader, client_writer = await client.create_stream()
                    client_writer.write(b"ping")
                    close(client_writer)
                    with self.assertRaisesMessage(
                        RuntimeError, "Cannot write to a closed stream"
                    ):
                        client_writer.write(b"more")
                    with self.assertRaisesMessage(
                        RuntimeError, "Cannot write to a closed stream"
                    ):
                        client_writer.writelines([b"more"])

    @asynctest
    async def test_wait_connected_twice(self) -> None:
        configuration = QuicConfiguration(is_client=True, idle_timeout=5)
        configuration.load_verify_locations(cafile=SERVER_CACERTFILE)
        async with connect(
            self.server_host,
            self.bogus_port,
            configuration=configuration,
            wait_connected=False,
        ) as client:
            waiter = asyncio.ensure_future(client.wait_connected())
            await asyncio.sleep(0)

            with self.assertRaisesMessage(RuntimeError, "Already awaiting connected"):
                await client.wait_connected()

            waiter.cancel()

    @asynctest
    async def test_combined_key(self) -> None:
        config1 = QuicConfiguration()
        config2 = QuicConfiguration()
        config1.load_cert_chain(SERVER_CERTFILE, SERVER_KEYFILE)
        config2.load_cert_chain(SERVER_COMBINEDFILE)

        self.assertEqual(config1.certificate, config2.certificate)
