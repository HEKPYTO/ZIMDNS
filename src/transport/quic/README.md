# QUIC transport module

QUIC version 1 (RFC 9000) for DoQ and DoH/3 is implemented in this
directory. TLS 1.3 handshake processing and traffic secrets come from system
GnuTLS. Packet protection, frame coding, transport parameters, streams, flow
control, connection state, and the UDP server loop are Zig code in this
repository.

| File | Responsibility |
|---|---|
| `types.zig` | Version, limits, transport error codes, connection IDs, packet number spaces, encryption levels, and shared error set. |
| `varint.zig` | RFC 9000 variable-length integer decode and encode, bounded to `2^62 - 1`. |
| `crypto.zig` | RFC 9001 initial secrets, packet key derivation, header protection, AEAD encryption/decryption, and Retry integrity tag. |
| `frame.zig` | QUIC v1 frame decode, encode, length calculation, and validation. |
| `streams.zig` | Stream ID helpers, receive reassembly, send buffering, flow control, reset/stop-sending accounting, and stream retirement. |
| `connection.zig` | Connection configuration, transport parameters, packet processing, handshake integration, frame dispatch, timers, and callbacks. |
| `server.zig` | UDP socket, poll loop, Retry and version negotiation, admission caps, connection table, and reaping. |
| `tls.zig` | GnuTLS server session wrapper, ALPN gate, transport parameter extension, and handshake callbacks. |
| `gnutls_abi.zig` | Hand-written `extern "c"` GnuTLS declarations used by `tls.zig`. |
| `recovery.zig` | Standalone packet-number coding, ACK range set, RTT, loss, congestion, and PTO model with tests. |

## Constants and wire primitives

`types.zig` fixes QUIC version 1 (`0x00000001`), the maximum variable-length
integer value `2^62 - 1`, the 1200-byte minimum Initial datagram size, the
65527-byte maximum UDP payload size, and the 20-byte maximum connection ID.
It defines the transport error codes from `NO_ERROR` through
`NO_VIABLE_PATH`, `EncryptionLevel` (`initial`, `handshake`, `application`),
`PacketNumberSpace` (`initial`, `handshake`, `application`), connection IDs,
and stateless reset tokens.

`varint.zig` decodes 1, 2, 4, and 8-byte variable-length integers and encodes
the shortest form. Decode rejects truncated input; encode rejects values
above `2^62 - 1`. `decodeAt` leaves the position unchanged on failure.

## Packet protection and TLS seam

`crypto.zig` implements RFC 9001 in Zig:

- Initial secrets derived from the client destination connection ID using
  the RFC 9001 initial salt.
- HKDF key, IV, and header-protection derivation for AES-128-GCM-SHA256,
  AES-256-GCM-SHA384, and ChaCha20-Poly1305-SHA256.
- AEAD packet payload encryption and decryption with nonce and additional
  authenticated data handling.
- Header protection masks for AES and ChaCha20, and the Retry integrity tag.
- A `nextSecret` helper for the key-update derivation function. Tests cover
  the RFC 9001 Appendix A vectors, all three suites, nonce boundaries, and
  malformed key material.

The connection installs TLS secrets for the handshake and application
levels through `tls.zig`; Initial keys are derived locally from the
destination connection ID. Outgoing packets use a 4-byte packet number
encoding. Incoming packets accept 1 to 4-byte packet numbers and reconstruct
the full number against the largest received packet number in that space.

`tls.zig` loads the PEM certificate and key with
`gnutls_certificate_set_x509_key_file` and creates a GnuTLS server session
with these properties:

- TLS 1.3 only. The priority string disables TLS 1.3 compatibility mode,
  restricts cipher suites to AES-128-GCM, AES-256-GCM, and
  ChaCha20-Poly1305, and restricts groups to X25519, SECP256R1, SECP384R1,
  and SECP521R1.
- ALPN is mandatory with server precedence and accepts exactly one configured
  token of at most 8 bytes.
- The QUIC transport parameters extension is registered as extension type
  57 with a 256-byte payload limit.
- GnuTLS callbacks deliver handshake data, read/write traffic secrets,
  alerts, and remote transport parameters to the `Connection`. The early
  data encryption level is not mapped, so 0-RTT is not supported.
- `selectedAlpn`, `cipher`, and `isComplete` expose the negotiated ALPN,
  cipher suite, and handshake state.

`gnutls_abi.zig` declares only the GnuTLS functions, callbacks, constants, and
opaque types that `tls.zig` uses. Zig 0.17 removed `@cImport`, so the
declarations are hand-written. The build resolves GnuTLS include and library
paths from `GNUTLS_PREFIX`, then `pkg-config`, then Homebrew, and links
`gnutls`. A link smoke test checks `gnutls_check_version("3.8.0")`, so the
test suite requires GnuTLS 3.8.0 or newer.

## Frame codec

`frame.zig` supports the QUIC v1 frame set used by the connection:

- PADDING, PING, ACK, ACK with ECN counts, RESET_STREAM, STOP_SENDING,
  CRYPTO, NEW_TOKEN, all STREAM flag combinations, MAX_DATA,
  MAX_STREAM_DATA, MAX_STREAMS (bidirectional and unidirectional),
  DATA_BLOCKED, STREAM_DATA_BLOCKED, STREAMS_BLOCKED, NEW_CONNECTION_ID,
  RETIRE_CONNECTION_ID, PATH_CHALLENGE, PATH_RESPONSE, CONNECTION_CLOSE
  (transport and application), and HANDSHAKE_DONE.

Validation rejects stream IDs above the varint maximum, offset plus length
overflow, a zero-length NEW_TOKEN, MAX_STREAMS values above `2^60`, a
connection ID length outside 1 to 20, `retire_prior_to` above `sequence`,
and an application CONNECTION_CLOSE carrying a frame type. Unknown frame
types return `UnsupportedFrame`. A failed decode does not advance the input
position. The encoder emits a length-bearing STREAM frame, includes an offset
only when it is nonzero, and writes transport CONNECTION_CLOSE with a frame
type and application CONNECTION_CLOSE without one.

## Streams and flow control

`streams.zig` implements stream IDs, receive reassembly, and send state:

- Stream ID helpers identify client/server initiation and unidirectional or
  bidirectional direction from the low two bits.
- `Reassembler` accepts out-of-order ranges, rejects inconsistent overlap
  bytes, tracks final size and FIN, delivers contiguous data once, and
  enforces a maximum reassembled size. Its default limit is 1 MiB; the
  `StreamTable` creates each stream with the receive window configured for
  that stream.
- `StreamTable` maintains local and peer stream limits, per-stream send and
  receive windows, connection-level data accounting, and stream states. A
  peer stream ID opens all lower peer streams of that type up to the
  advertised limit. Exceeding the stream limit, receive window, final size,
  or a decreasing flow-control limit returns a typed error that the
  connection maps to a transport error code.
- Sending buffers up to `send_queue_limit` (64 KiB by default) per stream,
  supports `ok`, `would_block`, and `write_more` outcomes, tracks FIN
  separately from data, compacts acknowledged data, and resolves retransmit
  slices.
- Reset and STOP_SENDING return flow-control credit once, set final size
  consistently, and retire streams only after both receive and send sides
  are complete. Retirement marks the stream credit as returned; the DoQ and
  HTTP/3 handlers issue `MAX_STREAMS` once for the retired stream.

The `Connection` exposes `writevStream`, `openUniStream`, `extendMaxOffset`,
`extendMaxStreamOffset`, `extendMaxStreamsBidi`, and `extendMaxStreamsUni` to
handlers. Receive
data is credited only after the handler accepts it; discarded or malformed
input does not extend the peer's window.

## Connection state and limits

`connection.zig` implements the connection state machine
(`idle`, `initial`, `handshake`, `established`, `closing`, `draining`) and
the handler callback surface (`onStream`, `onHandshake`, `onStreamOpen`,
`onStreamClose`, `onStreamReset`, `onAck`, `onStopSending`, `onClose`, and
`flush`). It handles coalesced datagrams, per-space packet number tracking,
duplicate suppression, frame space rules, stream data, CRYPTO reassembly,
flow-control frames, connection close, and expiry timers. Queued MAX_DATA,
MAX_STREAM_DATA, and MAX_STREAMS control frames coalesce to the largest
pending value for their scope (connection, stream ID, or stream direction)
instead of accumulating duplicates; a requeued flow-control update is kept
only when its value is at least the current limit.

Default connection values:

| Setting | Default |
|---|---|
| Idle timeout | 30 seconds (negotiated down to a nonzero peer maximum) |
| PTO base | 1 second, exponential backoff capped at 16 seconds |
| Closing/draining timeout | 3 seconds |
| Maximum outgoing datagram | 1200 bytes |
| Advertised maximum UDP payload | 1200 bytes |
| ACK delay exponent | 3 |
| Maximum ACK delay | 25 ms |
| Bidirectional stream limit | 16 |
| Unidirectional stream limit | 16 |
| Connection data window | 1 MiB |
| Bidirectional stream window | 128 KiB |
| Unidirectional stream window | 16 KiB |
| Per-stream send queue | 64 KiB |
| CRYPTO buffer per encryption level | 32 KiB |
| Pending answer queue | 8 entries, 65537 bytes per response |
| Received packet-number ranges | 32 per space |
| ACK ranges processed per frame | first 32 |
| Sent packet entries per space | 32, preallocated |
| Frames recorded per sent packet | 8 |

Transport parameters encode and decode the standard v1 parameters: original
destination connection ID (0x00), idle timeout (0x01), maximum UDP payload
(0x03), initial maximum data (0x04), initial bidirectional local/remote and
unidirectional stream data (0x05 to 0x07), initial bidirectional and
unidirectional stream counts (0x08 and 0x09), ACK delay exponent (0x0a),
maximum ACK delay (0x0b), disable active migration (0x0c), active connection
ID limit (0x0e), initial and Retry source connection IDs (0x0f and 0x10),
and maximum DATAGRAM frame size (0x20). Duplicate parameter IDs below 64,
malformed values, a UDP payload below 1200, stream counts above `2^60`, an
ACK delay exponent above 20, a maximum ACK delay of 16384 ms or more, and
an active connection ID limit below 2 are rejected.

Frame space rules allow PADDING, PING, ACK, CRYPTO, and non-application
CONNECTION_CLOSE in Initial and Handshake packets. Application packets also
allow STREAM only in the established state and the other application frames
listed above. Violations close the connection with `PROTOCOL_VIOLATION`,
`FRAME_ENCODING_ERROR`, or the matching transport error.

Loss handling is bounded and explicit. An ACK removes acknowledged packets
and requeues any packet below the largest acknowledged packet number by 3 or
more. A PTO expiry requeues every outstanding packet and doubles the PTO up
to 16 seconds. Outstanding ack-eliciting packets are kept in a preallocated
per-space list of 32 entries counted in the port state budget; when full, the
oldest entry is evicted and its frames are requeued for retransmission. An
ACK frame with more than 32 ranges is validated, and ranges past the first 32
are ignored. MAX_STREAM_DATA and STOP_SENDING for unknown or retired streams
are ignored. Each packet records at most 8 frames.

Implemented subset limits: the server uses one local and one remote
connection ID, advertises `disable_active_migration`, accepts but does not
act on NEW_CONNECTION_ID and RETIRE_CONNECTION_ID, and does not initiate
packet key updates or track key phases. When new application receive keys are
installed, the previous receive keys are retained for three PTO intervals for
in-flight packets. The API supports QUIC DATAGRAM frames when configured, but
the peer maximum DATAGRAM frame size defaults to 0 until the peer advertises
it, and the server keeps its advertised maximum at 0, so the DoQ and DoH/3
ports do not offer that extension. `Connection.sendDatagram` requires the
established state, a nonzero peer DATAGRAM limit, and a payload that fits both
that limit and `max_datagram_size`; otherwise it returns `InvalidState`.
`max_datagram_size` caps outgoing UDP payloads at 1200 bytes, including
Initial padding to 1200 bytes.

`PendingQueue` stores up to 8 handler answers, each at most 65537 bytes. A
full queue falls back to a stream reset; if that cannot be queued, the queue
increments its dropped count. A response can be delivered in chunks through
`Connection.pending` and `flush`.

## Server loop and admission

`server.zig` owns a nonblocking UDP socket created with libc calls and a
single-threaded poll loop. Each step:

- Waits up to 100 ms for socket input or the earliest connection deadline.
- Drains at most 64 input datagrams.
- Processes connection expiry and flushes each connection up to 256 flush
  iterations per pass.
- Reaps dead or expired connections and calls the handler close callback
  before destruction.

Server caps come from the same constants as the transport parameters:
`MAX_CONNECTIONS` 32, `MAX_CONNECTIONS_PER_SOURCE` 4,
`MAX_STREAMS_PER_CONN` 16, `INITIAL_MAX_DATA` 1 MiB,
`INITIAL_MAX_STREAM_DATA_BIDI` 128 KiB, and
`INITIAL_MAX_STREAM_DATA_UNI` 16 KiB. The per-source cap counts active
connections by source IP address.

Long-header Initial datagrams below 1200 bytes are dropped. A new connection
without a Retry token gets a Retry packet whose token is HMAC-SHA256 over the
QUIC version, issue timestamp, original destination connection ID, Retry
source connection ID, client IP address and address family. The token is
valid for 10 seconds and is constant-time checked; it binds the IP address,
not the UDP port, so a client may rebind its source port. A token that fails
verification receives a stateless transport CONNECTION_CLOSE. Unsupported
versions receive Version Negotiation when the datagram is an Initial. The
server drops a new connection above the connection or per-source cap with a
stateless CONNECTION_CLOSE. Stateless responses are skipped when they would
exceed three times the triggering datagram length.

Existing connections are matched by local connection ID and full peer
endpoint for long headers and Initials, and by destination connection ID in
the short header for established traffic. `Server.peerOf` returns the peer
IP address to handlers, and `ipAddressFromStorage` maps IPv4, IPv6, and
IPv4-mapped IPv6 addresses.

## Loss recovery module

`recovery.zig` is a standalone model for packet number encoding and decoding,
ACK range set insertion and serialization (up to 64 ranges), RTT estimation,
packet and time loss detection, congestion window growth and halving, PTO
scheduling, and per-space packet tracking (up to 128 packets per space). It
uses a 1200-byte nominal datagram, a 10-datagram initial congestion window, a
2-datagram minimum window, a 25 ms maximum ACK delay, a 1 ms timer
granularity, and a 3-packet loss threshold. Its unit tests exercise loss,
timeout, duplicate ACK, congestion, and space discard cases. `connection.zig`
imports `recovery.zig` in a test block so `zig build test` executes its unit
tests; the server runtime path uses the smaller ACK gap and PTO requeue
mechanism described above.

## Build and tests

The module is compiled into the server binary and its tests run with
`zig build test`. Unit coverage includes RFC 9001 packet vectors, frame round
trips and malformed inputs, stream reassembly and flow-control edges, retry
token binding and token truncation, admission and amplification caps, packet
space allowlists, handshake and PTO transitions, transport parameter
validation, GnuTLS callback mapping, and the standalone loss recovery model.
