Examples
========

After checking out the code using git you can run:

.. code-block:: console

   pip install . -r requirements/examples.txt

The examples need a TLS certificate. For testing purposes, you can generate a
self-signed certificate for ``localhost`` with OpenSSL 3.0 or later, or
LibreSSL, using:

.. code-block:: console

   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
     -days 14 -subj /CN=localhost \
     -addext subjectAltName=DNS:localhost \
     -addext basicConstraints=critical,CA:FALSE \
     -keyout key.pem -out cert.pem

This certificate is only trusted by clients which are explicitly told to trust
it, so it is not suitable for real-world usage, which requires a certificate
issued by a recognised certificate authority.


HTTP/3
------

HTTP/3 server
.............

You can run the example server:

.. code-block:: console

   python examples/http3_server.py --certificate cert.pem --private-key key.pem

To serve HTTP/0.9 instead of HTTP/3, as the QUIC interop runner expects, add
``--legacy-http``:

.. code-block:: console

   python examples/http3_server.py --certificate cert.pem --private-key key.pem --legacy-http

HTTP/3 client
.............

You can run the example client to perform an HTTP/3 request:

.. code-block:: console

  python examples/http3_client.py --ca-certs cert.pem https://localhost:4433/

If the server was started with ``--legacy-http``, perform an HTTP/0.9 request
instead:

.. code-block:: console

  python examples/http3_client.py --ca-certs cert.pem --legacy-http https://localhost:4433/

You can also open a WebSocket over HTTP/3:

.. code-block:: console

  python examples/http3_client.py --ca-certs cert.pem wss://localhost:4433/ws

Chromium and Chrome usage
.........................

Some flags are needed to allow Chrome to communicate with the demo server. Most are not necessary in a more production-oriented deployment with HTTP/2 fallback and a valid certificate, as demonstrated on https://quic.aiortc.org/

- The `--ignore-certificate-errors-spki-list`_ instructs Chrome to accept the demo TLS certificate, even though it is not signed by a known certificate authority. If you use your own valid certificate, you do not need this flag.
- The `--origin-to-force-quic-on` forces Chrome to communicate using HTTP/3. This is needed because the demo server *only* provides an HTTP/3 server. Usually Chrome will connect to an HTTP/2 or HTTP/1.1 server and "discover" the server supports HTTP/3 through an Alt-Svc header.
- The `--enable-experimental-web-platform-features`_ enables WebTransport, because the specifications and implementation are not yet finalised. For HTTP/3 itself, you do not need this flag.

To access the demo server running on the local machine, compute the fingerprint of the certificate's public key, then launch Chromium or Chrome as follows:

.. code:: bash

  SPKI=$(openssl x509 -in cert.pem -pubkey -noout | \
    openssl pkey -pubin -outform der | \
    openssl dgst -sha256 -binary | \
    openssl enc -base64)

  google-chrome \
    --enable-experimental-web-platform-features \
    --ignore-certificate-errors-spki-list=$SPKI \
    --origin-to-force-quic-on=localhost:4433 \
    https://localhost:4433/

WebTransport
............

The demo server runs a :code:`WebTransport` echo service at `/wt`. You can connect by opening Developer Tools and running the following:

.. code:: javascript

  let transport = new WebTransport('https://localhost:4433/wt');
  await transport.ready;

  let stream = await transport.createBidirectionalStream();
  let reader = stream.readable.getReader();
  let writer = stream.writable.getWriter();

  await writer.write(new Uint8Array([65, 66, 67]));
  let received = await reader.read();
  await transport.close();

  console.log('received', received);

If all is well you should see:

.. image:: https://user-images.githubusercontent.com/1567624/126713050-e3c0664c-b0b9-4ac8-a393-9b647c9cab6b.png


DNS over QUIC
-------------

By default the server will use the `Google Public DNS`_ service, you can
override this with the ``--resolver`` argument.

By default the server will listen for requests on port 853, which requires
a privileged user. You can override this with the `--port` argument.

You can run the server locally using:

.. code-block:: console

    python examples/doq_server.py --certificate cert.pem --private-key key.pem --port 8053

You can then run the client with a specific query:

.. code-block:: console

    python examples/doq_client.py --ca-certs cert.pem --query-type A --query-name quic.aiortc.org --port 8053

Please note that for real-world usage you will need to obtain a valid TLS certificate.

.. _Google Public DNS: https://developers.google.com/speed/public-dns
.. _--enable-experimental-web-platform-features: https://peter.sh/experiments/chromium-command-line-switches/#enable-experimental-web-platform-features
.. _--ignore-certificate-errors-spki-list: https://peter.sh/experiments/chromium-command-line-switches/#ignore-certificate-errors-spki-list
