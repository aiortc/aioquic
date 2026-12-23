# Threat model

## What this project does and where untrusted input enters

aioquic is a QUIC, TLS 1.3 and HTTP/3 implementation in Python, used for
both clients and servers. Everything received from the network is
untrusted: UDP datagrams, and the QUIC frames, TLS messages and HTTP/3
frames they carry. The peer may be malicious, whether it is a client or a
server, and so may a third party which sends or replays datagrams.

The application is trusted, and so are its configuration, its
certificates and the arguments it passes to the public API.

## Components

- `src/aioquic/quic`, `src/aioquic/tls.py`, `src/aioquic/h3` and
  `src/aioquic/asyncio` matter most.
- WebTransport support is experimental: in scope, but less important.
- `examples` and `tests` are not part of the released package. Only report
  a problem in the examples if applications are likely to copy it.
- Report bugs in dependencies, such as `cryptography` and `pylsqpack`, to
  their own projects.

## How to exercise it

Run the tests with `python -m unittest discover -v`. `tests/utils.py` and
`tests/test_connection.py` have helpers to connect a client and a server in
memory. `examples/http3_server.py` and `examples/http3_client.py` run over
the network, with the certificates in `tests`.

## How we rate severity

A single asyncio event loop usually serves all the connections of a
process, so what matters most is whether a peer can affect the other
connections.

- Critical or high: bypassing certificate verification or packet
  protection, or leaking or corrupting the data of a connection.
- High: a peer which needs no credentials stalls the event loop, or
  exhausts the memory of the process, with little traffic.
- Medium: the same, when it requires conditions outside the attacker's
  control or a large number of connections or source ports.
- Medium: the cost is bounded, but far out of proportion to the traffic.
- Low: the effect is limited to the attacker's own connection.

## What not to report

- A peer which makes its own connection fail.
- Missing backpressure, which is a known gap. When receiving, flow control
  credit is returned as soon as data is delivered to the application, even
  if it has not processed the data. When sending, data is buffered without
  limit if the application writes faster than the peer reads. Do not
  report memory growth which results from either, in the QUIC, HTTP/3 or
  asyncio layers. Memory growth with another cause, such as state which is
  never released, is in scope.
- A cost which is proportional to the traffic the peer sends.
- Servers not validating client certificates: TLS client authentication is
  not supported.
- Deviations from the RFCs without a security impact.
- Problems which require the application to misuse the API, or to call the
  QUIC API directly on a connection managed by `H3Connection`.
