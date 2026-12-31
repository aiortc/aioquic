Changelog
=========

1.11.0
------

* Require `cryptography`_ 51 or later. aioquic no longer depends on pyOpenSSL
  and service-identity.

TLS
~~~

* Verify the server's certificate with `cryptography`_'s X.509 verifier, which
  applies the same kind of rules as web browsers. This mostly affects private
  certification authorities: certificates which do not follow these rules are
  now rejected, for instance a CA certificate without a key usage extension, or
  a server certificate which is marked as a CA. Server names which are not
  valid hostnames, such as those with underscores, are rejected too.

QUIC
~~~~

* Add :meth:`~aioquic.quic.connection.QuicConnection.get_statistics`, which
  returns the connection's round-trip times and congestion window.
* Close the connection when receiving a Stateless Reset, as :rfc:`9000`
  requires. Clients now learn at once that the server lost the state of the
  connection, for instance because it restarted, instead of waiting for the
  idle timeout.
* Close the connection with ``PROTOCOL_VIOLATION`` when TLS messages arrive in
  the wrong type of packet, as :rfc:`9001` requires.
* Recover faster from packet loss after the round-trip time has increased, and
  stop declaring packets lost too early when the peer delays its
  acknowledgements.
* Lower the memory and CPU cost of receiving data out of order.

HTTP/3
~~~~~~

* Close the connection with ``H3_CLOSED_CRITICAL_STREAM`` when the peer ends one
  of its QPACK streams, as :rfc:`9204` requires.

1.10.0
------

* Make aioquic a pure-Python package, by rewriting its last C extension in
  Python. A single wheel now works on every platform, and building from source
  no longer requires a compiler.

TLS
~~~

* Only use 0-RTT with the application protocol of the connection which issued
  the session ticket, as :rfc:`9846` requires. Tickets stored by earlier
  versions still resume sessions, but without 0-RTT if ALPN is used.

QUIC
~~~~

* Add path MTU discovery (:rfc:`8899`), which sends datagrams larger than 1200
  bytes when the network path carries them, and lowers the CPU cost of bulk
  transfers. Applications which manage their own UDP socket enable it with
  :meth:`~aioquic.quic.connection.QuicConnection.enable_path_mtu_discovery`.
  :attr:`~aioquic.quic.configuration.QuicConfiguration.max_datagram_size` is
  then the largest size to try, and now defaults to ``None``.
* Send two datagrams instead of one when a probe timeout fires, so that lost
  data reaches the peer sooner when there are further losses.
* Send rejected 0-RTT data again as soon as the handshake allows it, instead
  of waiting for loss recovery, and within the server's new limits. The
  connection was closed with ``FLOW_CONTROL_ERROR`` if these were lower than
  the session ticket's.
* Shorten close reasons which do not fit in a packet, instead of raising an
  exception when sending datagrams.
* Make :meth:`~aioquic.quic.connection.QuicConnection.close` raise
  :class:`~aioquic.quic.exceptions.OutOfRangeError` for a reason which cannot
  be encoded as UTF-8.
* Stop growing the CUBIC congestion window when packets sent before a loss are
  acknowledged.
* Lower the CPU cost of sending packets on connections with many idle streams.
* Lower the memory and CPU cost of connections which mostly receive data, by
  limiting how many of the packets they send only to acknowledge it are
  tracked.

asyncio
~~~~~~~

* Enable path MTU discovery on Linux, Windows and macOS 15 or later.
  Connections always start with datagrams of 1200 bytes, then work up to
  :attr:`~aioquic.quic.configuration.QuicConfiguration.max_datagram_size`, or
  to 1452 bytes if it is not set. Set it to 1200 to never send larger
  datagrams.

1.9.3
-----

QUIC
~~~~

* Send the same ClientHello after a Retry, as :rfc:`9000` requires, instead
  of a new one which servers may reject. The 0-RTT data sent before the Retry
  is now sent again.
* Declare the first flight lost after a Version Negotiation packet, so that it
  no longer takes up part of the congestion window for the rest of the
  connection, and send its 0-RTT data again.
* Only resume sessions with tickets from the same QUIC version, as
  :rfc:`9369` requires. Other tickets lead to a full handshake.
* Send data on streams opened before the handshake as soon as the peer's
  limits are known, instead of once the handshake completes. Servers now send
  it in their first flight, and clients resuming a session send it as 0-RTT
  data.
* Only use the remembered transport parameters in a client's 0-RTT packets,
  as :rfc:`9000` requires, instead of the server's new ones.
* Retransmit a server's NewSessionTicket like other data in probe packets,
  instead of ahead of lost responses, which the client could time out waiting
  for.
* Lower the CPU cost of parsing ACK frames with many ranges.
* Log "Payload decryption failed" when a packet cannot be decrypted, instead
  of an empty message.

HTTP/3
~~~~~~

* Stop letting :class:`~aioquic.quic.exceptions.StreamStateError` escape once
  QUIC has handled the peer's STOP_SENDING on the control stream or a QPACK
  stream. :meth:`~aioquic.h3.connection.H3Connection.handle_event` now closes
  the connection with ``H3_CLOSED_CRITICAL_STREAM``, and
  :meth:`~aioquic.h3.connection.H3Connection.send_goaway` raises
  :class:`~aioquic.h3.exceptions.InvalidConnectionStateError`.

asyncio
~~~~~~~

* Open the client socket in the server's address family, instead of a
  dual-stack IPv6 socket, so that :func:`~aioquic.asyncio.connect` works on
  systems without IPv6 or which do not let IPv6 sockets reach IPv4 addresses,
  such as OpenBSD. Connections to IPv4 servers now use plain IPv4 addresses
  instead of IPv4-mapped ones.

1.9.2
-----

* Publish releases using PyPI trusted publishing, with attestations.

1.9.1
-----

* Support Python 3.10 again, so that applications which cannot move to
  Python 3.11 yet get the fixes made since 1.3.0. Support had been dropped in
  1.4.0.

1.9.0
-----

* Require `cryptography`_ 48 or later.

TLS
~~~

* Add post-quantum key exchange with X25519MLKEM768, which combines ML-KEM-768
  with X25519. Clients offer it first, and servers use it whenever the client
  supports it, asking for a key share with a HelloRetryRequest if needed.
  Clients now send key shares for their first two groups only, and prefer
  X25519 over the NIST curves.
* Support HelloRetryRequest on both endpoints: servers send one when the
  client has no key share in a group they support, and clients answer one
  instead of aborting the handshake.

QUIC
~~~~

* Add :meth:`~aioquic.quic.connection.QuicConnection.is_closing` and
  :meth:`~aioquic.quic.connection.QuicConnection.can_send_stream_data`.
* Only fire :class:`~aioquic.quic.events.StopSendingReceived` while the
  application can still send, that is at most once per stream and before it
  wrote the FIN or reset the stream.
* Ignore a peer's ``max_idle_timeout`` of 0, which means it has no idle
  timeout, instead of closing the connection after three probe timeouts.
  :class:`~aioquic.quic.connection.QuicConnection` now raises
  :class:`~aioquic.quic.exceptions.ConnectionConfigurationError` for an idle
  timeout which cannot be advertised.
* Terminate server connections whose handshake has not completed 10 seconds
  after the client's first datagram.
* Lower the CPU cost of out-of-order stream data with many gaps, by limiting
  the ranges each stream may hold.
* Close the connection with ``PROTOCOL_VIOLATION`` when the peer acknowledges
  a packet which was not sent, as :rfc:`9000` recommends, instead of
  declaring every packet in flight lost.
* Accept a first client INITIAL without a CRYPTO frame on servers, instead
  of closing the connection with ``PROTOCOL_VIOLATION``.
* Find the private key anywhere in the certificate file given to
  :meth:`~aioquic.quic.configuration.QuicConfiguration.load_cert_chain`, in
  PKCS#8 or traditional format, and raise :class:`ValueError` straight away
  when no key is found or it does not match the certificate.
* Stop logging the trailing zero padding of datagrams as a dropped packet in
  qlog.
* Document :func:`~aioquic.quic.connection.stream_is_client_initiated` and
  :func:`~aioquic.quic.connection.stream_is_unidirectional`.

HTTP/3
~~~~~~

* Add :meth:`~aioquic.h3.connection.H3Connection.terminate_request`, which
  terminates the directions of a request stream which are still open and
  releases its state. Out-of-range error codes raise
  :class:`~aioquic.h3.exceptions.InvalidErrorCodeError`.
* Add :meth:`~aioquic.h3.connection.H3Connection.send_goaway`, which lets
  servers shut down a connection gracefully. Requests on later streams are
  rejected with ``H3_REQUEST_REJECTED``, so that clients can retry them.
  Clients now raise
  :class:`~aioquic.h3.exceptions.InvalidConnectionStateError` from
  :meth:`~aioquic.h3.connection.H3Connection.send_headers` for a new request
  once they received a GOAWAY.
* Report peer stream resets and STOP_SENDING on request streams with
  :class:`~aioquic.h3.events.ResetReceived` and
  :class:`~aioquic.h3.events.StopReceived` events.
* Add :attr:`~aioquic.h3.events.HeadersReceived.is_trailers`, which tells
  trailers apart from headers.
* Add a :attr:`~aioquic.h3.connection.H3Connection.quic_connection` property,
  which returns the underlying QUIC connection.
* Rework HTTP/3 datagrams (:rfc:`9297`):

  * Add the ``enable_datagrams`` option to
    :class:`~aioquic.h3.connection.H3Connection`, which enables HTTP/3
    datagrams without WebTransport. Enabling either now raises
    :class:`ValueError` when QUIC does not accept DATAGRAM frames.
  * Add :meth:`~aioquic.h3.connection.H3Connection.get_datagram_capacity`,
    which returns the largest datagram payload which can be sent for a
    stream.
  * Make :meth:`~aioquic.h3.connection.H3Connection.send_datagram` refuse
    datagrams which the peer cannot accept: when datagrams are not enabled
    on both endpoints, before the headers were sent, when the stream's send
    side is not open, or above the capacity, which raises
    :class:`~aioquic.h3.exceptions.DatagramCapacityError`.
  * Drop received datagrams for streams which cannot receive them, and close
    the connection with ``H3_DATAGRAM_ERROR`` when the quarter stream ID is
    too large.
  * Log HTTP/3 datagrams in qlog.

* Make :class:`~aioquic.h3.connection.H3Connection` raise
  :class:`~aioquic.h3.exceptions.InvalidConnectionStateError` from its send
  methods once the connection is closing, instead of encoding frames which
  are never sent, and from
  :meth:`~aioquic.h3.connection.H3Connection.create_webtransport_stream` when
  WebTransport is not enabled, instead of
  :class:`~aioquic.h3.exceptions.InvalidStreamTypeError`.
* Refuse server-initiated bidirectional streams on HTTP/3 clients, unless
  WebTransport is enabled and the stream starts with ``WEBTRANSPORT_STREAM``,
  with ``H3_STREAM_CREATION_ERROR``.
* Lower the memory cost of the `http3_server` example, by releasing each
  request handler once its application finishes instead of when the
  connection closes, and stop leaving unhandled task errors when clients go
  away.

asyncio
~~~~~~~

* Add a :attr:`~aioquic.asyncio.QuicConnectionProtocol.quic_connection`
  property, which returns the underlying QUIC connection.
* Fix the lifecycle of the asyncio streams of
  :class:`~aioquic.asyncio.QuicConnectionProtocol`:

  * Release a stream's state once both of its parts have ended. Without a
    stream handler, streams the peer opens are ignored.
  * Raise :class:`ConnectionResetError` when the peer resets or stops a
    stream, and :class:`ConnectionError` from streams cut off by a closed
    connection, instead of an end of file which made them look complete.
  * Make :meth:`~aioquic.asyncio.QuicConnectionProtocol.create_stream` raise
    :class:`ConnectionError` once the connection is closing, and never return
    the same stream twice.
  * Make ``StreamWriter.wait_closed()`` return, and implement
    ``StreamWriter.abort()``.

1.8.0
-----

* Remove HTTP/3 server push, which saw almost no deployment. Clients no
  longer send MAX_PUSH_ID, so servers cannot push, and either endpoint now
  closes the connection with ``H3_ID_ERROR`` on a CANCEL_PUSH frame, as
  :rfc:`9114` requires when no push was allowed. The ``push_id`` field of
  :class:`~aioquic.h3.events.HeadersReceived` and
  :class:`~aioquic.h3.events.DataReceived` is gone. For compatibility,
  ``H3Connection.send_push_promise()`` is kept as a deprecated stub which
  always raises ``NoAvailablePushIDError``, and ``PushPromiseReceived`` is
  never emitted. They will be removed in a future release.
* Make :class:`~aioquic.quic.connection.QuicConnection` raise exceptions
  derived from :class:`~aioquic.quic.exceptions.QuicError`, such as
  :class:`~aioquic.quic.exceptions.OutOfRangeError` or
  :class:`~aioquic.quic.exceptions.StreamStateError`. Code which catches
  :class:`ValueError` or :class:`RuntimeError` around its methods should
  catch :class:`~aioquic.quic.exceptions.QuicError` instead.
* Make :class:`~aioquic.h3.connection.H3Connection` raise exceptions derived
  from :class:`~aioquic.h3.exceptions.H3Error`, such as
  :class:`~aioquic.h3.exceptions.InvalidStreamIdError`,
  :class:`~aioquic.h3.exceptions.InvalidStreamStateError` or
  :class:`~aioquic.h3.exceptions.InvalidStreamTypeError`, before any state
  changes. Code which catches :class:`ValueError` or :class:`RuntimeError`
  around its methods must catch :class:`~aioquic.h3.exceptions.H3Error`
  instead.
* Report the negotiated cipher suite and the peer's certificates in
  :class:`~aioquic.quic.events.HandshakeCompleted`.
* Only accept keyword arguments in
  :class:`~aioquic.quic.configuration.QuicConfiguration`.
* Document :class:`~aioquic.tls.CipherSuite` and
  :attr:`~aioquic.quic.configuration.QuicConfiguration.cipher_suites`.
  Cipher suites now have their IANA names, such as
  ``TLS_AES_128_GCM_SHA256``. The old names remain as aliases, which will be
  removed in a future release.
* Mark WebTransport support as experimental, as its specification is still a
  draft. Passing ``enable_webtransport`` to
  :class:`~aioquic.h3.connection.H3Connection` positionally is deprecated.
* Fix WebTransport stream handling:

  * Release bidirectional WebTransport streams once the peer's half ends,
    instead of keeping them until the connection closes.
  * Read the reply on a bidirectional WebTransport stream we opened as
    WebTransport data, instead of parsing it as HTTP/3 frames.
  * Only accept the WebTransport signal value as the first bytes of a request
    stream, as later drafts require, and close the connection with
    ``H3_FRAME_ERROR`` otherwise.
  * Treat WebTransport signals and streams as unknown when WebTransport is
    not enabled, and raise
    :class:`~aioquic.h3.exceptions.InvalidStreamTypeError` from
    :meth:`~aioquic.h3.connection.H3Connection.create_webtransport_stream`.

* Add :meth:`~aioquic.quic.connection.QuicConnection.get_datagram_frame_capacity`,
  which returns the largest DATAGRAM frame payload which can be sent.
  :meth:`~aioquic.quic.connection.QuicConnection.send_datagram_frame` now
  raises :class:`~aioquic.quic.exceptions.ConnectionStateError` or
  :class:`~aioquic.quic.exceptions.DatagramFrameCapacityError` for a payload
  which cannot be sent, instead of queueing it. Document how to receive
  DATAGRAM frames with
  :attr:`~aioquic.quic.configuration.QuicConfiguration.max_datagram_frame_size`.
* Add experimental support for reliable stream resets
  (draft-ietf-quic-reliable-stream-reset), enabled with
  :attr:`~aioquic.quic.configuration.QuicConfiguration.reliable_stream_reset`
  and used with
  :meth:`~aioquic.quic.connection.QuicConnection.reset_stream_at`.
* Add the
  :attr:`~aioquic.quic.configuration.QuicConfiguration.migrate_to_preferred_address`
  option, which lets clients that send through a connected UDP socket or a
  tunnel with a single destination stay on the server's original address.
* Report GOAWAY frames to HTTP/3 clients with a
  :class:`~aioquic.h3.events.GoAwayReceived` event, and validate their IDs as
  :rfc:`9114` requires.
* Disable the QPACK dynamic table for headers received over HTTP/3, so a
  stream is never held waiting for dynamic table entries. Headers sent can
  still use the peer's dynamic table.
* Lower the memory cost of the peer's data:

  * Raise flow control limits from the data delivered to the application,
    with a window which doubles on each raise up to 16 times its configured
    size, instead of doubling the limits whenever the peer sent past half of
    them.
  * Limit TLS handshake messages to 64 KiB.
  * Limit HTTP/3 field sections to 64 KiB once decoded, as advertised in
    ``SETTINGS_MAX_FIELD_SECTION_SIZE``, and refuse larger ones with
    ``H3_EXCESSIVE_LOAD``.
  * Refuse oversized HEADERS, SETTINGS and MAX_PUSH_ID frames from their
    header instead of buffering their payload.

* Lower the CPU cost of reassembling TLS messages received in many chunks,
  and of adding to a range set with many ranges, which out-of-order STREAM
  frames and partly acknowledged stream data produce.
* Improve TLS compliance with :rfc:`9846`, which obsoletes :rfc:`8446`:

  * Abort the handshake when the ServerHello does not echo the client's
    ``legacy_session_id``, when either hello's ``legacy_session_id`` is
    longer than 32 bytes, or when a ServerHello carries extensions the client
    did not request.
  * Reject EncryptedExtensions answering extensions the client did not
    request, early data accepted on a full handshake, extensions with
    leftover data, and repeated extensions.
  * Reject a ClientHello with compression methods other than null, missing
    mandatory extensions, or a PSK without key exchange modes.
  * Send ``illegal_parameter`` for a ServerHello cipher suite the client did
    not offer, ``protocol_version`` for a ``legacy_version`` other than
    0x0303, and ``bad_certificate`` for a certificate which fails to parse,
    instead of raising an exception which left the connection to time out.
  * Accept resumption with any cipher suite which shares the hash of the
    session ticket's cipher suite.
  * Use session tickets for at most 7 days, whatever their lifetime.

* Reject 0-RTT data on servers whose limits are lower than those stored in
  the session ticket, as :rfc:`9000` requires, and resume without 0-RTT data
  on clients whose session ticket has missing or invalid transport
  parameters, instead of raising an exception from ``connect()``.
* Stop sending MAX_STREAM_DATA once a stream's final size is known, as
  :rfc:`9000` recommends.
* Hold back RESET_STREAM and STOP_SENDING frames on streams above the peer's
  stream limit, which made the peer close the connection with
  ``STREAM_LIMIT_ERROR``.
* Decode ACK delays with the peer's ``ack_delay_exponent`` instead of the
  default one.
* Make :meth:`~aioquic.quic.connection.QuicConnection.stop_stream` a no-op on
  a stream which has been discarded, and
  :meth:`~aioquic.quic.connection.QuicConnection.handle_timer` a no-op once
  the connection has terminated, instead of raising an exception.
* Fix ``datagrams_to_send()`` raising an :class:`IndexError` on a server
  which dropped the first datagram it was given, when driving
  :class:`~aioquic.quic.connection.QuicConnection` with your own I/O.
* Accept ``SETTINGS_H3_DATAGRAM`` from peers which do not accept QUIC
  DATAGRAM frames, as :rfc:`9297` allows.
* Log qlog events in the format of draft-ietf-quic-qlog-main-schema-14,
  quic-events-13 and h3-events-13, and log HTTP field names and values which
  are not valid UTF-8 as hex instead of raising an exception.
* Only serve HTTP/0.9 from the `http3_server` example when the new
  ``--legacy-http`` option is passed.
* Remove the interop example, superseded by the QUIC interop runner.
* Require `pylsqpack`_ 1.1.1 or later.

1.7.2
-----

* Fix data written to a stream returned by
  :meth:`~aioquic.asyncio.QuicConnectionProtocol.create_stream` being
  truncated when it was a :class:`memoryview` whose items are wider than one
  byte.
* Improve type annotations: all functions in the library are now annotated.
* Fix the demo application with Starlette 1.0.
* Remove the SiDUCK example, as the draft it implemented expired without being
  adopted.

1.7.1
-----

* Fix streams which never ended when their FIN, written after all their data
  had been sent, did not fit in the packet being built: the FIN was never
  sent, so the peer kept waiting for it.
* Derive the keys for QUIC version 2 key updates with the ``quicv2 ku``
  label, as :rfc:`9369` requires. After its first key update, a QUIC version
  2 connection could no longer exchange packets with a conforming peer.
* Reject a FIN or RESET_STREAM whose final size is below the data already
  received with ``FINAL_SIZE_ERROR``, as :rfc:`9000` recommends, instead of
  silently discarding the data beyond it.
* Drop 1-RTT packets which a server receives on a connection ID it never
  issued or which the client retired, as :rfc:`9000` requires, instead of
  switching to that connection ID.
* Discard Retry packets which a client receives after processing a packet
  from the server, or whose Retry Token is empty, as :rfc:`9000` requires.
  Such a Retry restarted the connection attempt, and broke an established
  connection.
* Discard 0-RTT keys once 1-RTT keys are in use, as :rfc:`9001` requires:
  on servers when the first 1-RTT packet arrives, on clients when they
  install 1-RTT keys.

1.7.0
-----

* Migrate clients to the server's preferred address, as :rfc:`9000` allows.

  .. note::

     If you drive :class:`~aioquic.quic.connection.QuicConnection` with your
     own I/O, you must send each datagram to the address returned alongside
     it by ``datagrams_to_send()``. That address may now differ from the one
     passed to ``connect()``, so a connected UDP socket or a tunnel with a
     single fixed destination no longer works.

* Add :meth:`~aioquic.quic.connection.QuicConnection.get_peer_address`, which
  returns the address datagrams are currently sent to. It can change when
  either endpoint migrates.
* Improve path validation and connection migration as :rfc:`9000` requires:

  * Discard datagrams received by clients from unknown server addresses.
  * Pad datagrams carrying PATH_CHALLENGE or PATH_RESPONSE frames to 1200
    bytes, within the anti-amplification limit.
  * Retransmit lost PATH_CHALLENGE frames on servers, abandon failed
    validations and revert to the last validated address.
  * Answer path probes on servers on the path they arrive on, with a
    connection ID kept for each path.
  * Keep outstanding PATH_CHALLENGE data for each path, and ignore a
    PATH_RESPONSE that matches no challenge instead of closing the
    connection.
  * Keep clients on the preferred address when the server probes them from
    its original address.
  * Reset the spin bit when changing connection ID.

* Grant MAX_STREAMS credit as the peer's streams close, instead of whenever
  half the limit was used, so the stream limit bounds concurrency. Stream IDs
  an application skips can no longer be used later.
* Restart the idle timer when sending the first ack-eliciting packet after
  receiving one, as :rfc:`9000` requires.
* Fix handshakes stalling or failing:

  * Pad datagrams carrying INITIAL packets to 1200 bytes even when the
    congestion window is full, as :rfc:`9000` requires. A client sending
    0-RTT data could send short datagrams, which servers discard.
  * Acknowledge 0-RTT packets before the handshake completes, as :rfc:`9000`
    requires.
  * Send lost HANDSHAKE data even when the congestion window is full, instead
    of stalling until the idle timeout when no probe timer was armed.
  * Only assume the server's INITIAL packets were lost while the client is
    waiting for the ServerHello, as :rfc:`9002` describes, instead of sending
    spurious probes for packets it cannot decrypt later on.

* Do not arm the ACK timer or the probe timeout while the anti-amplification
  limit leaves no room to send, as :rfc:`9002` requires. A server answering a
  0-RTT request could otherwise busy loop until the client sent again, or
  until the idle timeout.
* Stop servers from exceeding the anti-amplification limit by one byte when a
  packet's only frame is a single byte, such as a PING.
* Improve ACK frame handling as :rfc:`9000` requires:

  * Reject ACK frames containing negative packet numbers with
    ``FRAME_ENCODING_ERROR``.
  * Keep at most 64 ACK ranges, and leave out the oldest ranges which do not
    fit in an ACK frame.
  * Lower the cost of processing ACK frames, which now grows with the number
    of ranges and of newly acknowledged packets, not of packets in flight.

* Encrypt retry tokens with AES-GCM instead of RSA, which makes validating
  them much cheaper. Only accept a token on the Retry packet's connection ID
  and for 30 seconds, to limit replays as :rfc:`9000` requires.
* Support interim (1xx) responses in HTTP/3. A final response which follows
  them is no longer rejected as trailers.
* Reject HTTP/3 messages containing connection-specific header fields, and
  only allow ``TE: trailers``, as :rfc:`9114` requires.
* Abort HTTP/3 request streams with ``H3_REQUEST_INCOMPLETE`` when they end
  before their HEADERS frame, instead of keeping them until the connection
  closes.
* Skip interim responses in the `httpx` example.

1.6.1
-----

* Fix handshakes stalling under packet loss:

  * Install the client's Handshake write key on receiving the ServerHello, as
    :rfc:`8446` and :rfc:`9001` allow. If the server's EncryptedExtensions
    was lost, the client could not acknowledge the server's Handshake
    packets, which deadlocked against servers whose probes carry no data.
  * Retransmit the oldest unacknowledged packet's data when the PTO fires,
    instead of sending a bare PING, as :rfc:`9002` recommends. Lost data such
    as HANDSHAKE_DONE or a request's STREAM frame no longer waits for the
    probe's acknowledgement to be retransmitted.

* Stop treating a PTO expiry or a CRYPTO data retransmission as a congestion
  event, as :rfc:`9002` requires.
* Fail pending requests and WebSocket reads in the `http3_client` example when
  the connection terminates, instead of waiting indefinitely.

1.6.0
-----

* Abort the TLS handshake with an alert, instead of raising an exception which
  left the connection hung, when the peer sends a malformed certificate, a
  certificate whose key cannot be loaded, a CertificateVerify algorithm which
  does not match its key, a ClientHello or ServerHello without a key share, a
  server name which is not ASCII, or an empty Certificate message.
* Only use RSASSA-PSS for RSA signatures in CertificateVerify and reject
  PKCS#1 v1.5 signatures from the peer, as :rfc:`8446` requires.
* Close the connection with ``no_application_protocol`` when ALPN negotiation
  fails, including when the server selects no protocol, several protocols or
  one the client did not offer.
* Fix session resumption failing with a ``BufferWriteError`` when the session
  ticket or the key share is large, such as with X25519MLKEM768.
* Send session tickets only after the client's Finished. A client which never
  completed the handshake could make the server retransmit them indefinitely.
* Harden connection establishment as :rfc:`9000` and :rfc:`9001` require:

  * Close the connection with ``INVALID_TOKEN`` when a Retry token is invalid,
    instead of leaving the client waiting for its idle timeout.
  * Discard packets whose Source Connection ID differs from the server's
    first Initial, and Retry packets reusing the original Destination
    Connection ID.
  * Treat a non-empty ``legacy_session_id`` in the ClientHello as a
    ``PROTOCOL_VIOLATION``.
  * Reject ``initial_max_streams`` transport parameters above 2^60.
  * Defer key updates requested before the handshake is confirmed.

* Improve loss recovery and congestion control as :rfc:`9002` requires: do not
  arm the PTO for application data before the handshake is confirmed, keep the
  client's PTO backoff until the server has validated its address, and
  collapse the congestion window on persistent congestion.
* Discard locally-initiated unidirectional streams once they finish, instead
  of keeping them until the connection closes. Sending data on a stream which
  has been discarded now raises :class:`ValueError` instead of silently
  creating a new stream.
* Answer STOP_SENDING with a RESET_STREAM carrying the peer's error code.
* Check for allocation failure in ``Buffer`` and reject a negative capacity
  with :class:`ValueError`.
* Fix HTTP/3 stream end handling: report the end of a stream when it arrives
  with a trailing unknown frame or PUSH_PROMISE, instead of never reporting
  it, and close the connection with ``H3_FRAME_ERROR`` when a frame is
  truncated by the end of the stream, instead of passing off a truncated
  body as complete.
* Fix HTTP/3 server push handling:

  * Resume a PUSH_PROMISE blocked on QPACK as a PUSH_PROMISE, instead of
    closing the connection with ``H3_MESSAGE_ERROR``.
  * Treat ``MAX_PUSH_ID`` as the largest allowed push ID, and close the
    connection with ``H3_ID_ERROR`` when a push ID exceeds it or when it is
    reduced.
  * Close the connection with ``H3_STREAM_CREATION_ERROR`` when a server
    receives a push stream.

1.5.0
-----

* Fix several ways a peer could make memory usage grow without bound:

  * Retire HTTP/3 unidirectional streams once they end, and HTTP/3 streams
    which are reset or stopped by the peer, or which end while blocked on
    QPACK.
  * Stop delivering stream events after a stream's receiving side has
    finished, so a duplicate FIN or RESET_STREAM is not reported again.
  * Forget peer connection ID sequence numbers below ``retire_prior_to``.

* When a reset stream is reset again or receives more data, do not count its
  final size against connection-level flow control a second time. Counting it
  twice could close a well-behaved peer's connection with FLOW_CONTROL_ERROR.
* Close the connection with ``H3_FRAME_ERROR`` when a SETTINGS or PUSH_PROMISE
  frame is truncated, instead of raising an exception to the application.
* Abort the TLS handshake with an ``illegal_parameter`` alert when the peer's
  key share is invalid, and only accept key shares for groups the server
  supports.
* Stop using assertions to validate data received from the peer, so malformed
  input closes the connection or drops the packet, including when running with
  ``-O``.
* Raise :class:`ValueError` for invalid arguments and :class:`RuntimeError`
  for calls made in the wrong state, such as writing to a stream after it has
  ended or been reset, instead of failing an assertion.
* Send a QPACK Stream Cancellation when a stream with a blocked header block
  is reset, and treat resetting or stopping an HTTP/3 control or QPACK stream
  as a connection error, as :rfc:`9114` and :rfc:`9204` require.
* Do not send a FIN when closing the writer of a receive-only stream in the
  :doc:`asyncio API <asyncio>`.
* Require `pylsqpack`_ 1.0 or later.

1.4.0
-----

* Perform header protection and payload encryption in Python using
  `cryptography`_ instead of a C extension linked to `OpenSSL`_. This fixes
  memory safety issues when handling malformed packets, lifts the 1500-byte
  limit on received packets and removes the need for OpenSSL development
  headers when building from source.
* Discard duplicate packets as required by :rfc:`9000` section 12.3.
* Limit the number of network paths per connection.
* Do not reply to Version Negotiation packets with another Version
  Negotiation packet.
* Discard unknown HTTP/3 frames incrementally instead of buffering them.
* Handle HTTP/3 frame types as defined by :rfc:`9114`.
* Add support for Python 3.15, drop support for Python 3.10.

1.3.0
-----

* Ensure PATH_CHALLENGE frames are sent before other frame types.
* Reclaim memory when HTTP/3 streams end.
* Limit the number of remote PATH_CHALLENGE stored per path.
* Avoid assertion error when receiving multiple STOP_SENDING frames.
* Improve type annotations.
* Make it possible to use LibreSSL instead of OpenSSL.
* Add support Python 3.13 and 3.14, drop support for Python 3.8 and 3.9.
* Build binary wheels for `musllinux`_.
* Build binary wheels against `OpenSSL`_ 3.5.4.
* Add command-line argument to the `http3_client` example to request
  a key update during interoperability tests.

1.2.0
-----

* Add support for compatible version handling as defined in :rfc:`9368`.
* Add support for QUIC Version 2, as defined in :rfc:`9369`.
* Drop support for draft QUIC versions which were obsoleted by :rfc:`9000`.
* Improve datagram padding to allow better packet coalescing and reduce the
  number of roundtrips during connection establishement.
* Fix server anti-amplification checks during address validation to take into
  account invalid packets, such as datagram-level padding.
* Allow asyncio clients to make efficient use of 0-RTT by passing
  `wait_connected=False` to :meth:`~aioquic.asyncio.connect`.
* Add command-line arguments to the `http3_client` example for client
  certificates and negotiating QUIC Version 2.

1.1.0
-----

* Improve path challenge handling and compliance with :rfc:`9000`.
* Limit the amount of buffered CRYPTO data to avoid memory exhaustion.
* Enable SHA-384 based signature algorithms and SECP384R1 key exchange.
* Build binary wheels against `OpenSSL`_ 3.3.0.

1.0.0
-----

* Ensure no data is sent after a stream reset.
* Make :class:`~aioquic.h3.connection.H3Connection`'s
  :meth:`~aioquic.h3.connection.H3Connection.send_datagram` and
  ``send_push_promise`` methods raise an
  :class:`~aioquic.h3.exceptions.InvalidStreamTypeError` exception if an
  invalid stream ID is specified.
* Improve the documentation for
  :class:`~aioquic.asyncio.QuicConnectionProtocol`'s
  :meth:`~aioquic.asyncio.QuicConnectionProtocol.transmit` method.
* Fix :meth:`~datetime.datetime.utcnow` deprecation warning on Python 3.12
  by using `cryptography`_ 42.0 and timezone-aware :class:`~datetime.datetime`
  instances when validating TLS certificates.
* Build binary wheels against `OpenSSL`_ 3.2.0.
* Ignore any non-ASCII ALPN values received.
* Perform more extensive HTTP/3 header validation in
  :class:`~aioquic.h3.connection.H3Connection`.
* Fix exceptions when draining stream writers in the :doc:`asyncio API <asyncio>`.
* Set the :class:`~aioquic.quic.connection.QuicConnection` idle timer according to
  :rfc:`9000` section 10.1.
* Implement fairer stream scheduling in :class:`~aioquic.quic.connection.QuicConnection`
  to avoid head-of-line blocking.
* Only load `certifi`_ root certificates if none was specified in the
  :class:`~aioquic.quic.configuration.QuicConfiguration`.
* Improve padding of UDP datagrams containing Initial packets to comply with :rfc:`9000`
  section 14.1.
* Limit the number of pending connection IDs marked for retirement to prevent a possible
  DoS attack.

.. _certifi: https://github.com/certifi/python-certifi
.. _cryptography: https://cryptography.io/
.. _musllinux: https://peps.python.org/pep-0656/
.. _OpenSSL: https://www.openssl.org/
.. _pylsqpack: https://github.com/aiortc/pylsqpack
