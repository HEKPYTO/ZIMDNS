# HTTP/3 transport module

HTTP/3 (RFC 9114) runs on the in-tree QUIC connection in `../quic` and is used
by the DoH/3 listener in `src/transport/doh3.zig`. The module implements the
request/response subset DoH/3 needs: DATA and HEADERS request streams, SETTINGS
and GOAWAY on the control stream, QPACK with the static table only, and no
server push, CONNECT, extended CONNECT, or dynamic QPACK table.

| File | Responsibility |
|---|---|
| `frames.zig` | HTTP/3 frame constants, SETTINGS and GOAWAY structures, frame decode and encode. |
| `huffman.zig` | RFC 7541 Huffman table encode and decode with padding and EOS validation. |
| `qpack.zig` | QPACK prefixed integers, static table, field section decode and encode, header validation, and size accounting. |
| `connection.zig` | HTTP/3 connection state, control and QPACK streams, request decoding, response encoding, flow credit, reset handling, and GOAWAY. |

## Limits and error codes

`connection.zig` exports the limits used by the DoH/3 handler and the state
budget test:

| Constant | Value |
|---|---|
| `ALPN` | `h3` |
| `MAX_HEADER_BYTES` | 8192 decoded header bytes |
| `MAX_BODY_LEN` | 65535 body bytes |
| `MAX_STREAMS` | 16 request streams and 16 peer unidirectional streams |
| `MAX_STATE_BYTES_PER_PORT` | 150 MiB worst-case budget |
| `RESPONSE_BUFFER_LEN` | 65535 + 536 bytes |

It also declares the HTTP/3 error codes from `H3_NO_ERROR` (0x100) through
`H3_VERSION_FALLBACK` (0x110) and the QPACK stream error codes
`QPACK_DECOMPRESSION_FAILED` (0x200), `QPACK_ENCODER_STREAM_ERROR` (0x201),
and `QPACK_DECODER_STREAM_ERROR` (0x202).

## Frames

`frames.zig` handles DATA (0x00), HEADERS (0x01), CANCEL_PUSH (0x03),
SETTINGS (0x04), PUSH_PROMISE (0x05), GOAWAY (0x07), and MAX_PUSH_ID (0x0d).
Unknown frame types decode into an `unknown` value that carries the frame type
and payload so the connection can ignore them where the protocol allows.

SETTINGS decode recognizes QPACK maximum table capacity (0x01), maximum field
section size (0x06), and QPACK blocked streams (0x07). Duplicate setting
identifiers, including unknown identifiers, fail decode. Setting identifiers
0x02 through 0x05 (the HTTP/2 settings identifiers) are rejected. SETTINGS
encode preserves unknown raw entries and can emit the three known settings.
CANCEL_PUSH, GOAWAY, and MAX_PUSH_ID payloads must contain exactly one
variable-length integer. PUSH_PROMISE decodes a push ID followed by a field
section.

## Huffman coding

`huffman.zig` contains the RFC 7541 static Huffman table. `encode` computes the
exact encoded length and pads the final byte with all-ones bits. `decode`
walks a comptime-built trie, rejects the EOS symbol and malformed input,
requires a partial final symbol to be at most 7 bits and padded with all-ones
bits, and returns `Truncated` if the output buffer is too small.

## QPACK

`qpack.zig` implements the RFC 9204 static table and QPACK field sections:

- Prefixed integer decode and encode support prefix widths from 1 to 8 bits
  and reject malformed continuation bytes and overflow.
- Field section decode requires a Required Insert Count of 0 and a
  non-negative Base. Dynamic indexed lines, dynamic name references, and
  post-base dynamic indexes fail with `DynamicReference`.
- Static indexed fields, static name references with literal values, and
  literal name and value pairs are accepted. String literals can be Huffman
  coded or plain on input.
- Header validation rejects an empty field name and duplicate pseudo headers.
- Decoded size accounting charges 2 bytes plus the name and value lengths for
  every field; exceeding `max_bytes` fails with `DecodedSizeTooLarge`.
- Field section encode writes a zero Required Insert Count and Base, uses
  static exact (`0xc0` prefix) and static name references (`0x50` prefix) when
  available, and writes literal names with the `0x20` prefix and literal
  strings in plain form, with the never-index bit clear.

The connection passes `MAX_HEADER_BYTES` (8192) as the decoded field budget.

## Connection and streams

`Connection` wraps a `quic.Connection`, installs one request callback handler,
and tracks the local and peer critical streams:

- `start` opens three local unidirectional streams: the control stream
  (type 0x00) with a SETTINGS frame advertising maximum field section size
  8192, QPACK maximum table capacity 0, and QPACK blocked streams 0, followed
  by the QPACK encoder stream (type 0x02) and QPACK decoder stream (type
  0x03). Calling `start` twice fails.
- The peer control stream must begin with SETTINGS. A second SETTINGS frame,
  SETTINGS after another frame, a missing initial SETTINGS, or a control stream
  closed before SETTINGS fails the connection with `H3_MISSING_SETTINGS`,
  `H3_FRAME_UNEXPECTED`, or `H3_SETTINGS_ERROR` as appropriate. Request streams
  are processed even before peer SETTINGS arrives because QUIC streams can
  reorder. DATA, HEADERS, and PUSH_PROMISE on the control stream fail with
  `H3_FRAME_UNEXPECTED`; GOAWAY is stored; CANCEL_PUSH and MAX_PUSH_ID are
  accepted and ignored; unknown control frames are ignored.
- Control and SETTINGS payloads are captured up to 8192 bytes. All consumed
  control-stream bytes, including ignored and discarded payloads, are credited
  back to the peer. Oversized SETTINGS fail with `H3_SETTINGS_ERROR`; oversized
  other captured frames fail with `H3_FRAME_ERROR`.
- Peer unidirectional stream type 0x01 (push) fails with
  `H3_STREAM_CREATION_ERROR`. Duplicate peer control, encoder, or decoder
  streams fail the same way. The peer encoder stream accepts only byte 0x20
  (dynamic table capacity zero); any other byte fails with
  `QPACK_ENCODER_STREAM_ERROR`. The peer decoder stream must be empty; any
  byte fails with `QPACK_DECODER_STREAM_ERROR`. Closing either dynamic QPACK
  stream fails with `H3_CLOSED_CRITICAL_STREAM`; unknown unidirectional stream
  types and their bytes are ignored and their consumed bytes are credited back
  to the peer. Accepted QPACK encoder-stream bytes are also credited.
- Closing or resetting a critical stream fails the connection with
  `H3_CLOSED_CRITICAL_STREAM`. A peer reset of a request stream marks the
  request aborted and returns `H3_REQUEST_CANCELLED` on the stream. STOP_SENDING
  aborts the response state for that stream. Closing a peer stream destroys its
  state and returns bidirectional or unidirectional stream credit exactly once,
  with a 32-entry recent-ID guard against double credit.
- At most 16 live request-state entries and 16 peer unidirectional-state
  entries are kept per connection. A new entry over the cap fails the
  connection with `H3_EXCESSIVE_LOAD`.

## Request decoding

Only client-initiated bidirectional streams carry requests. Request streams
may arrive before peer SETTINGS and are processed incrementally and bounded:

- One HEADERS frame begins the header section. A second HEADERS frame resets
  the stream with `H3_MESSAGE_ERROR`. DATA before HEADERS fails the connection
  with `H3_FRAME_UNEXPECTED`. SETTINGS, CANCEL_PUSH, PUSH_PROMISE, GOAWAY, and
  MAX_PUSH_ID on a request stream fail the connection with
  `H3_FRAME_UNEXPECTED`; unknown frames are ignored.
- The compressed HEADERS block is stored in the stream response buffer up to
  32768 bytes (four times `MAX_HEADER_BYTES`). A larger block is discarded and
  sets the header-too-large flag. QPACK decode uses the 8192-byte decoded
  field budget; a `DecodedSizeTooLarge` result sets the same flag, while
  `DynamicReference` fails the connection with `QPACK_DECOMPRESSION_FAILED`.
- `:method` is stored in an 8-byte buffer, `:path` in a 2048-byte buffer, and
  `content-type` in a 64-byte buffer. A `:path` or `content-type` that does not
  fit sets the header-too-large flag. Duplicate `:method`, `:path`, or
  `content-type` sets the duplicate flag. A `content-length` must be decimal
  digits; duplicates, non-digits, and values above 65535 set the
  content-length error or payload-too-large flag.
- DATA payloads are buffered up to `MAX_BODY_LEN` (65535) bytes. More data sets
  the payload-too-large flag and triggers an early response. DATA beyond a
  declared content-length sets the content-length error flag. Header or body
  bytes that are discarded do not extend flow credit; accepted bytes credit
  both the stream and connection receive windows.
- A GET request with no content-length is answered once HEADERS completes. A
  POST or a request with content-length waits for stream FIN. FIN with an
  active frame or partial frame header resets the stream with
  `H3_FRAME_ERROR`; FIN before HEADERS resets with `H3_REQUEST_INCOMPLETE`;
  a content-length that differs from the received body sets the
  content-length error flag.

The decoded request is delivered to the handler with flags for header-too-large,
payload-too-large, content-length error, duplicate fields, and missing method
or path. The handler must call `respond`; if it returns without responding,
the connection writes a 500 response.

## Responses, credit, and shutdown

`Response` carries status, optional `allow`, `content-type`, and
`cache-control` fields, and a body. `respond` encodes a QPACK field section
(:status plus any optional fields) and a HEADERS frame, then an optional DATA
frame. A response body is capped at `MAX_BODY_LEN`; each response is written
as HEADERS then DATA through `quic.writevStream` with FIN and retried from
`flush` after partial writes. If response encoding fails, the connection
tries a 500 response and otherwise fails the connection with
`H3_INTERNAL_ERROR`.

`sendGoAway(last_stream_id)` writes GOAWAY on the local control stream and
records the sent state. A received GOAWAY is stored for the handler. `close`
closes the underlying QUIC connection with an application error code.
`connectionError` exposes the first connection-level HTTP/3 error so the DoH/3
handler can close the QUIC connection with it.

## State budget and tests

The `src/transport/doh3.zig` worst-case size calculation,
`quicWorstCaseBytes()`, sums per connection the QUIC and HTTP/3 connection
structs, connection and per-stream receive windows, per-stream parser state,
response buffers, and unidirectional stream state, stream table entries,
`3 * 32` preallocated sent-packet entries, and `3 * 32 KiB` CRYPTO buffers,
multiplies by 32 connections, and asserts at compile time that a port stays
within `MAX_STATE_BYTES_PER_PORT` (150 MiB). The two QUIC ports together stay
under 300 MiB.

Unit tests in `connection.zig` cover stream startup and SETTINGS, pre-SETTINGS
request decoding, GET and POST request handling, header and body limits, QPACK
dynamic-reference and decoded-size errors, content-length validation,
control-stream protocol errors and credit, oversized controls, critical stream
reset and STOP_SENDING, bidirectional and unidirectional stream credit
returning once, unknown unidirectional stream credit, request stream abort and
partial response retries, GOAWAY emission, control-stream missing SETTINGS,
wrong stream frames, ignored unknown frames, and discarded request bytes not
earning flow credit. Tests in `qpack.zig`, `frames.zig`, and `huffman.zig` cover
the static table, literal and indexed QPACK field encoding masks, Huffman
decoding, and frame round trips and validation.
