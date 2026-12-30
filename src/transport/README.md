# `src/transport`

Encrypted request paths share the runtime answer entry point, per-client
policy, and the encrypted-DNS opt-in gate. TCP transports terminate TLS
through system OpenSSL 3.x. DoQ and DoH/3 run on the in-tree QUIC and HTTP/3
modules with system GnuTLS providing the TLS 1.3 handshake and traffic
secrets.

## What is served

DNS-over-TLS (RFC 7858) is served: `--serve-dot` terminates a TLS 1.3
handshake with the `dot` ALPN token and then speaks the RFC 7858 section 3.3
two-octet length-prefixed framing over that channel, reusing the runtime
answer path and the TCP framing bounds. The port never answers DNS in
cleartext: the handshake comes first, a client that offers no common ALPN
token is refused at the ALPN gate before any DNS byte, and the identity is
loaded before the port is bound, so a broken certificate or key refuses the
run and leaves no port open.

The resolver also speaks DoT as a client: a `forwarder <address>:853 tls
<name>` configuration sends every upstream query, including the DS and
DNSKEY chain fetches it needs to validate an answer, over one TLS connection
(`tls_client.zig`). The handshake offers the `dot` ALPN token and accepts a
server that negotiates none, refuses a server that selects a different token,
verifies the certificate against the platform trust store (or the
`forwarder-ca-file` bundle when the operator configured one) and the
operator's name, and never falls back to a cleartext exchange. Under
`ddr-client on` the same client is reused for a verified DDR designation: it
verifies the designating resolver's IP in the certificate's iPAddress SAN
with no SNI on the wire (RFC 9462 section 6.3), and the DoH client gains the
same `postWithVerification` split for its DDR path.

A `forwarder <address>:443 doh <name> <path>` configuration speaks DoH as a
client (`doh_client.zig`): one RFC 8484 section 4.1 POST per query with
`application/dns-message` on the request and required on the answer, a
content-length or chunked response body, and no cleartext fallback. It speaks
HTTP/1.1 with the `http/1.1` ALPN token, the same disclosed deviation the
serving side carries; a provider whose endpoint requires HTTP/2 answers with a
non-200 status and the hop fails closed.

DoH (RFC 8484) is served: `--serve-doh` terminates a TLS 1.3 handshake with
the `http/1.1` ALPN token and then maps the RFC 8484 section 4.1 GET and
POST requests to DNS wire bytes, answering with `application/dns-message`
and `cache-control: max-age=<TTL>`. RFC 8484 section 5.2 makes HTTP/2 the
minimum RECOMMENDED version of HTTP for DoH, so an HTTP/1.1-only server
breaks no MUST of that document, but the negotiated token is `http/1.1` and
never `h2`, so a client that requires HTTP/2 cannot use this port.

The strict-TLS transfer channel (RFC 9103) is served: `--serve-xfr`
terminates a TLS 1.3 handshake with the `dot` token, as section 7.1 requires,
and then speaks the RFC 7858 framing over that channel, so a secondary can
pull an AXFR or IXFR over an encrypted session. A transfer is served only
for a zone an `allow-transfer` line grants; a zone with no matching entry
gets REFUSED. Section 7.3 recommends port 853.

DoH over HTTP/3 (RFC 9114) is served: `--serve-doh3` terminates the QUIC
handshake with the `h3` ALPN token (RFC 9114 section 3.1) and maps the same
RFC 8484 GET and POST requests as the HTTP/1.1 port, answering with
`application/dns-message` and `cache-control: max-age=<TTL>`. The port never
answers cleartext DNS.

DNS-over-QUIC (RFC 9250) is served: `--serve-doq` terminates the QUIC
handshake with the `doq` ALPN token (RFC 9250 section 4.2) over one UDP port
and then speaks RFC 9250 section 4.1 framing: one client-initiated
bidirectional stream per query, carrying a single DNS message behind the
same two-octet length prefix as DNS-over-TCP. The port never answers non-QUIC
traffic: a cleartext DNS/UDP or DNS/TCP frame gets no DNS answer.

Every encrypted listener requires `--enable-encrypted-dns` or
`encrypted-dns on`, plus `--tls-cert-file` and `--tls-key-file` (or the
config directives `tls-cert-file` and `tls-key-file`). The identity is loaded
before any listener binds. A selected encrypted loop with no matching
`listen dns` line binds `127.0.0.1:1053`. Use `listen dns dot
<address>:853`, `listen dns doq <address>:853`, `listen dns doh
<address>:443`, or `listen dns doh3 <address>:443` for the registered ports;
the strict-TLS transfer channel uses the `dot` listener address.

## QUIC and HTTP/3 stack

QUIC v1 and HTTP/3 are implemented in this repository. `src/transport/quic`
owns packet protection, transport parameters, frame coding, stream state,
connection state, the UDP server loop, and the GnuTLS TLS seam.
`src/transport/http3` owns HTTP/3 frames, QPACK, Huffman coding, control
streams, and request stream handling. See [QUIC module](quic/README.md) and
[HTTP/3 module](http3/README.md) for the per-file details.

GnuTLS supplies the TLS 1.3 handshake, ALPN selection, and traffic secrets
through the hand-set ABI in `src/transport/quic/gnutls_abi.zig`. The QUIC
packet keys, header protection, frame codec, streams, and HTTP/3 semantics
are Zig code in this repository. `build.zig` resolves GnuTLS include and
library paths from `GNUTLS_PREFIX` when set, then from `pkg-config`, then
from `brew`, and links `gnutls`; the TLS link test requires GnuTLS 3.8.0 or
newer.

The server enforces these bounds on each QUIC port:

- 32 connections total and 4 connections per source IP address.
- 16 client-initiated bidirectional streams and 16 unidirectional streams
  per connection.
- Flow-control windows of 1 MiB per connection, 128 KiB per bidirectional
  stream, and 16 KiB per unidirectional stream.
- A 30 second idle timeout (the minimum of the local value and a nonzero
  peer value), a 1 second base PTO with exponential backoff up to 16
  seconds, and a 3 second closing/draining timeout.
- A 1200-byte maximum outgoing UDP datagram; Initial datagrams are padded
  to the 1200-byte minimum. The server socket receives up to 65527 bytes.
- A worst-case per-port state budget of 150 MiB, checked at compile time by
  `quicWorstCaseBytes()` and the size test in `doh3.zig`. Per connection the
  formula counts the QUIC and HTTP/3 connection structs, receive windows,
  per-stream parser state, response buffers, unidirectional stream state,
  stream table entries, preallocated sent-packet tracking of 32 entries in
  each of the three packet number spaces, and the 3 x 32 KiB CRYPTO buffers,
  times 32 connections. The two QUIC ports together stay under 300 MiB.

Before a new connection is admitted, a tokenless Initial datagram receives
a Retry carrying an HMAC-SHA256 token bound to the version, client IP
address, original destination connection ID, and Retry source connection ID.
The token is valid for 10 seconds. An invalid token gets a stateless
CONNECTION_CLOSE; stateless responses respect the 3x amplification limit.
Admission above the connection or per-source caps also gets a stateless
CONNECTION_CLOSE. The server routes established connections by local
connection ID and peer endpoint, and short headers are accepted only for an
existing connection.

Active migration is disabled in the server transport parameters, and each
connection uses one local and one remote connection ID. QUIC v1 key update
initiation and 0-RTT are not implemented; newly installed application receive
keys retain the previous keys for three PTO intervals. The server does not
advertise the QUIC DATAGRAM extension, and the peer DATAGRAM limit defaults to
0 until advertised; the internal send and receive path exists but the server
ports do not enable it. `Connection.sendDatagram` requires the established
state, a nonzero peer DATAGRAM limit, and a payload that fits both that limit
and the 1200-byte outgoing cap; otherwise it returns `InvalidState`.

## DoQ behavior and limits

`src/transport/doq.zig` serves RFC 9250 over `quic/server.zig` with ALPN
`doq` and a 30 second idle timeout. Each query uses one client-initiated
bidirectional stream with one two-octet length-prefixed DNS message. The
maximum DNS message is 65535 bytes.

A zero-length frame, a frame longer than 65535 bytes, trailing bytes after
the single message, a second query on the same stream, or a non-bidirectional
or server-initiated stream is reset with `DOQ_PROTOCOL_ERROR` (0x2). A stream
is answered once and retired; stream credit is returned once when the stream
is retired or reset. The registry in `stream_registry.zig` is bounded at 16
entries per connection and keyed by `{ connection, stream }`, so stream IDs
do not collide across connections and connection close drops all owned
entries.

DoQ is query-only: an AXFR request is answered REFUSED by the runtime. The
handler moves `doq_queries_total` for each valid query it answers.
`--max-requests` stops the DoQ loop once the completed query count reaches
the configured limit.

## DoH/3 behavior and limits

`src/transport/doh3.zig` serves RFC 9114 over the in-tree QUIC and HTTP/3
modules with ALPN `h3`. On handshake it opens the HTTP/3 control stream,
QPACK encoder stream, and QPACK decoder stream. The server advertises
`MAX_FIELD_SECTION_SIZE` 8192, `QPACK_MAX_TABLE_CAPACITY` 0, and
`QPACK_BLOCKED_STREAMS` 0; QPACK dynamic table references are rejected,
Huffman-coded request fields are accepted, and server push is not used.

A client request is one request stream carrying one HEADERS frame followed by
optional DATA frames. The HTTP/3 layer enforces:

- 16 live request streams and 16 peer unidirectional streams per connection.
- An 8192-octet decoded header budget. A compressed HEADERS block over
  32768 bytes is discarded and flagged. `:path` is stored in a 2048-byte
  buffer, `content-type` in a 64-byte buffer, and `:method` in an 8-byte
  buffer; a `:path` or `content-type` that does not fit answers 431.
- A 65535-byte body cap. A larger DATA payload or a larger declared
  content-length answers 413. Malformed, duplicate, or mismatched
  content-length, a missing `:method` or `:path`, or duplicate
  `content-type` answers 400.
- Exactly one HEADERS frame; malformed QPACK field sections or duplicate
  pseudo headers reset the request stream with `H3_MESSAGE_ERROR`; dynamic
  table references fail the connection with `QPACK_DECOMPRESSION_FAILED`; a
  second HEADERS resets the stream with `H3_MESSAGE_ERROR`; DATA before
  HEADERS fails the connection with `H3_FRAME_UNEXPECTED`. A request stream
  with an incomplete frame or header resets with `H3_FRAME_ERROR`, and a
  stream that ends before HEADERS resets with `H3_REQUEST_INCOMPLETE`.

The DoH/3 handler answers a complete request with status precedence:
431 header too large, 413 payload too large, 400 malformed request, 405
method not allowed with `allow: GET, POST`, then the DoH mapping. GET
`/dns-query?dns=<base64url no padding>` and POST `/dns-query` with
`application/dns-message` return 200 with `content-type:
application/dns-message` and `cache-control: max-age=<minimum TTL>` (the
minimum answer TTL, or the SOA minimum when there are no answers); a wrong
path is 404, bad base64 or body is 400, and a bad POST media type is 415.
POST `/dns-query` with `application/oblivious-dns-message` takes the ODoH
path and returns `cache-control: no-store` on success. Each query that reaches
the runtime answer path moves `doh3_queries_total`.

On stop or when `--max-requests` is reached, the handler sends HTTP/3 GOAWAY
on the control stream and stops after all connections have closed. Per-port
state stays within the 150 MiB budget checked in `doh3.zig`.

## DoH HTTP/1.1 mapping and limits

RFC 9112 section 6.1 requires rejecting a request whose headers disagree
about the body. The HTTP/1.1 DoH channel answers 400 to a request that
carries a transfer coding (this channel decodes no chunked body), to a
request that declares two different content lengths, and to a missing Host
header on HTTP/1.1; an Expect header answers 417. An unsupported method
answers 405 with `allow: GET, POST`. A request head over the 8192-octet
budget answers 431, a body over the 65535-octet budget answers 413, a POST
whose media type is not `application/dns-message` answers 415, and a
connection serves at most 16 exchanges, with the last exchange carrying
`connection: close` so the client does not reuse a connection the server is
about to close.

## Oblivious DoH (RFC 9230) on both DoH channels

Both the HTTP/1.1 port (`doh.zig`) and the HTTP/3 port (`doh3.zig`) serve
ODoH target behavior behind the same request mapping. A POST to `/dns-query`
whose content-type is `application/oblivious-dns-message` is opened with
`odoh.openQuery`, the inner DNS query is answered through the same
`runtime.answerFromTcp` entry point (peer address, recursion policy, cookie
check, and local zones all apply), padded, and sealed with
`odoh.sealResponse`. A sealed answer is 200 with content-type
`application/oblivious-dns-message` and `cache-control: no-store`. The crypto
is the RFC 9230 section 9 mandatory suite: DHKEM(X25519, HKDF-SHA256)
0x0020, HKDF-SHA256 0x0001, AES-128-GCM 0x0001.

Status codes: 200 on a sealed answer, 401 on an unknown key id, 400 on a
malformed or undecryptable message or a bad inner DNS query, 404 when ODoH
is requested but no target is configured, and 500 on a padding or sealing
failure. GET is plain DoH only; the GET path ignores the ODoH media type.

## The TLS stacks

The TCP encrypted listeners (DoT, DoH HTTP/1.1, and strict-TLS transfers)
use `openssl_tls.zig` with system OpenSSL 3.x (`ssl` and `crypto`, linked).
`openssl_tls.zig` owns one `SSL*` per connection directly on the nonblocking
socket fd, a shared read-only `SSL_CTX`, TLS 1.3 minimum, an ALPN select
callback restricted to the transport's configured token, and verification
(`SSL_VERIFY_PEER` with `SSL_set1_host` for DNS names, IP SAN via
`X509_VERIFY_PARAM_set1_ip_asc` with no SNI for IP literals) before any DNS
byte. The TLS server wrapper records the negotiated token after the
handshake and rejects a missing or different token with `AlpnMismatch`
before any DNS or HTTP byte. `SSL_ERROR_WANT_READ` and
`SSL_ERROR_WANT_WRITE` poll the fd against one absolute deadline per
iteration; expiry is typed, and fatal errors close without sending
close_notify. The ABI surface is the hand-set extern declarations in
`openssl_abi.zig` because Zig 0.17 removed `@cImport`; OpenSSL 3.0 or newer
is required and refused otherwise. No test-only bypass exists outside tests:
production paths never set `insecure`.

The QUIC listeners use `quic/gnutls_abi.zig` and `quic/tls.zig` with system
GnuTLS. `quic/tls.zig` creates a TLS 1.3-only server session with ALPN
mandatory and server precedence restricted to one token, the QUIC transport
parameters extension (type 57), and callbacks for handshake data, traffic
secrets, alerts, and remote transport parameters. Cipher suites are
AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305; groups are X25519,
SECP256R1, SECP384R1, and SECP521R1. `quic/gnutls_abi.zig` holds the
hand-declared GnuTLS extern declarations used by the wrapper.

## Bounds shared by the TCP encrypted ports

The three TCP encrypted listeners (DoT, DoH HTTP/1.1, and the RFC 9103
strict-TLS transfer channel) share one channel helper,
`src/transport/channel.zig`, so their bounds cannot drift apart. A
connection is bounded by the operator's `tcp-max-connection-duration` and
every frame runs under one absolute deadline on the raw descriptor under the
TLS connection, never under a socket timeout: a blocked read that hits
`SO_RCVTIMEO` surfaces as `EAGAIN`, which the threaded standard-library
backend treats as a fatal error and answers with a panic, so a stalled peer
would take the whole server down. A DoT or strict-TLS connection serves at
most 16 frames and a DoH connection at most 16 exchanges, matching the
cleartext TCP listener's 16-frame cap. The DoH channel adds one absolute
deadline per exchange on top of that, and the strict-TLS transfer channel
applies the same SIGHUP zone reload the cleartext paths apply.

Every encrypted listener also applies the per-client policy the cleartext
TCP listener applies: the peer address reaches the runtime, so the recursion
ACL and the DNS cookie check see the same client whichever port the query
arrived on.

The invariants that hold whichever transport is served: no cleartext on a
port the operator configured as encrypted, the transport's ALPN token
selected (`dot`, `http/1.1`, `doq`, or `h3`), TLS 1.3 or later on the TLS
transports and the QUIC TLS handshake, and a fail-closed refusal when the
transport cannot be provided.

## External interop

`test/interop/harness.py` drives the built binary from outside: `kdig` over
DoT and DoQ, `curl` over DoH, `aioquic` over DoH/3 and DoQ, `pyhpke` over
ODoH, and `kdig` over the strict-TLS transfer channel. The in-process tests
cover the ALPN refusal, the cleartext refusal, and the framing bounds. A
missing external tool is a hard failure, not a skip; the requirements and
focused modes are in `test/interop/README.md`.
