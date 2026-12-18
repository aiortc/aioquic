from dataclasses import dataclass, field
from os import PathLike
from typing import Any, TextIO

from ..tls import CipherSuite, SessionTicket, _load_cert_chain
from .logger import QuicLogger
from .packet import QuicProtocolVersion

SMALLEST_MAX_DATAGRAM_SIZE = 1200


@dataclass(kw_only=True)
class QuicConfiguration:
    """
    A QUIC configuration.
    """

    alpn_protocols: list[str] | None = None
    """
    A list of supported ALPN protocols.
    """

    cipher_suites: list[CipherSuite] | None = None
    """
    The TLS cipher suites to use, in order of preference, or `None` for the
    defaults. The server picks the first of its cipher suites which the client
    offers.
    """

    congestion_control_algorithm: str = "reno"
    """
    The name of the congestion control algorithm to use.

    Currently supported algorithms: `"reno", `"cubic"`.
    """

    connection_id_length: int = 8
    """
    The length in bytes of local connection IDs.
    """

    idle_timeout: float = 60.0
    """
    The idle timeout in seconds, at least 1 millisecond.

    The connection is terminated if nothing is received for the given duration.
    A server also terminates a connection whose handshake has not completed
    within 10 seconds.
    """

    is_client: bool = True
    """
    Whether this is the client side of the QUIC connection.
    """

    max_data: int = 1048576
    """
    Connection-wide flow control window.

    The window grows as received data is delivered, up to 16 times this value.
    """

    max_datagram_frame_size: int | None = None
    """
    The maximum size in bytes of DATAGRAM frames this endpoint accepts. Set it
    to accept DATAGRAM frames (:rfc:`9221` recommends 65535), or leave it as
    `None` to not accept them.
    """

    max_datagram_size: int | None = None
    """
    The maximum QUIC payload size in bytes to send, excluding UDP or IP overhead.

    By default this is 1200 bytes, or 1452 bytes once
    :meth:`~aioquic.quic.connection.QuicConnection.enable_path_mtu_discovery`
    was called, in which case it is only reached if the network path allows it.

    The asyncio API enables path MTU discovery on Linux, Windows and macOS 15 or
    later. Set this to 1200 to never send larger datagrams.
    """

    max_stream_data: int = 1048576
    """
    Per-stream flow control window.

    The window grows as received data is delivered, up to 16 times this value.
    """

    migrate_to_preferred_address: bool = True
    """
    Whether to migrate to the server's preferred address, if it advertises one.

    Disable this if datagrams can only be sent to the address passed to
    :meth:`~aioquic.quic.connection.QuicConnection.connect`, for instance with a
    connected UDP socket or a tunnel with a single fixed destination.

    .. note:: This is only used by clients.
    """

    quic_logger: QuicLogger | None = None
    """
    The :class:`~aioquic.quic.logger.QuicLogger` instance to log events to.
    """

    reliable_stream_reset: bool = False
    """
    Whether to let the peer reset streams reliably, which still delivers a
    stream's data up to a given size.

    .. warning::

        This option is experimental, as reliable stream resets are still an
        Internet-Draft (draft-ietf-quic-reliable-stream-reset). It could change
        or be removed in a future release.
    """

    secrets_log_file: TextIO | None = None
    """
    A file-like object in which to log traffic secrets.

    This is useful to analyze traffic captures with Wireshark.
    """

    server_name: str | None = None
    """
    The server name to use when verifying the server's TLS certificate, which
    can either be a DNS name or an IP address.

    If it is a DNS name, it is also sent during the TLS handshake in the
    Server Name Indication (SNI) extension.

    .. note:: This is only used by clients.
    """

    session_ticket: SessionTicket | None = None
    """
    The TLS session ticket which should be used for session resumption.
    """

    token: bytes = b""
    """
    The address validation token that can be used to validate future connections.

    .. note:: This is only used by clients.
    """

    # For internal purposes, not guaranteed to be stable.
    cadata: bytes | None = None
    cafile: str | None = None
    capath: str | None = None
    certificate: Any = None
    certificate_chain: list[Any] = field(default_factory=list)
    initial_rtt: float = 0.1
    original_version: int | None = None
    private_key: Any = None
    quantum_readiness_test: bool = False
    supported_versions: list[int] = field(
        default_factory=lambda: [
            QuicProtocolVersion.VERSION_1,
            QuicProtocolVersion.VERSION_2,
        ]
    )
    verify_mode: int | None = None

    def load_cert_chain(
        self,
        certfile: str | PathLike,
        keyfile: str | PathLike | None = None,
        password: bytes | str | None = None,
    ) -> None:
        """
        Load a private key and the corresponding certificate.

        `certfile` contains the certificate, followed by any intermediate
        certificates. It may also contain the private key, which is used if
        `keyfile` is omitted. An encrypted private key is decrypted with
        `password`.
        """
        self.certificate, self.certificate_chain, self.private_key = _load_cert_chain(
            certfile, keyfile, password
        )

    def load_verify_locations(
        self,
        cafile: str | None = None,
        capath: str | None = None,
        cadata: bytes | None = None,
    ) -> None:
        """
        Load a set of "certification authority" (CA) certificates used to
        validate other peers' certificates.
        """
        self.cafile = cafile
        self.capath = capath
        self.cadata = cadata
