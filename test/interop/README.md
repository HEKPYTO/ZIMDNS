# External interop and differential-oracle suite

This directory proves behavior from outside the repository. Nothing here is
an in-repo unit test: the suite drives the built `zimdns` binary with BIND
(`dig`, `delv`, `nsupdate`, `named-checkzone`), Knot (`kdig`, `kzonecheck`),
ldns, curl, and compares authoritative answers against a BIND 9 authoritative
server that serves the same zone file.

## Requirements

- `zig build` produced `zig-out/bin/zimdns`.
- External tools on `PATH`: `dig`, `delv`, `named`, `named-checkzone`,
  `dnssec-keygen`, `dnssec-verify`, `nsupdate`, `kdig`, `kzonecheck`,
  `ldns-verify-zone`, `curl`, `openssl`.
  macOS: `brew install bind knot ldns`.
- `kdig` must support `+quic`; older Knot packages do not.
- `dnspython`, `aioquic`, `pyhpke`, `cryptography`: create a virtual
  environment once. `aioquic` proves DoH/3 and DoQ, `pyhpke` (with
  `cryptography`) proves ODoH, and `cryptography` proves BIND RSA key
  conversion. `openssl` issues the self-signed certificates for the encrypted
  listener checks.

```sh
python3 -m venv .interop-venv
.interop-venv/bin/pip install dnspython aioquic pyhpke cryptography
.interop-venv/bin/python test/interop/harness.py --zimdns zig-out/bin/zimdns
```

Focused DoQ interop runs only the kdig and aioquic DoQ checks:

```sh
.interop-venv/bin/python test/interop/harness.py --zimdns zig-out/bin/zimdns --doq-only
```

It requires `kdig`, `named-checkzone`, `openssl`, `dnspython`, and `aioquic`;
the other external tools are not needed.

Focused DoH/3 interop runs only the aioquic DoH/3 check:

```sh
.interop-venv/bin/python test/interop/harness.py --zimdns zig-out/bin/zimdns --doh3-only
```

It requires `openssl`, `dnspython`, and `aioquic`.

Focused ODoH interop runs only the pyhpke ODoH target check:

```sh
.interop-venv/bin/python test/interop/harness.py --zimdns zig-out/bin/zimdns --odoh-only
```

It requires `curl`, `openssl`, `dnspython`, `pyhpke`, and `cryptography`.

Exit code 0 means every selected external check and differential comparison
passed. A missing tool is a hard failure; the suite exists to produce external
evidence, not to skip when the evidence is unavailable. The `--doq-only`,
`--doh3-only`, and `--odoh-only` paths run their named checks only and need
only the tools for those checks.

## What runs

- Authoritative differential oracle: ZIMDNS and BIND 9 answer a corpus that
  covers positive answers, NXDOMAIN, NODATA, wildcard, CNAME, DNAME, a
  delegation referral with glue, and typed RDATA. Rcode, the AA/TC bits, the
  answer RRsets, and the negative proof/authority section must match exactly.
  This runs over UDP and TCP.
- External clients: `dig` and `kdig` over UDP and TCP, `dig AXFR` and
  `dig IXFR`, `named-checkzone` and `kzonecheck` over the transferred zone.
- DNSSEC algorithms: RSA/SHA-256, ECDSA P-384, and Ed25519 zones each
  pass `dnssec-verify` and `ldns-verify-zone`; the ECDSA zone carries a
  published ZONEMD that `ldns-verify-zone` checks.
- DoH: `curl` GET and POST against the encrypted listener with a
  self-signed certificate.
- ODoH: `pyhpke` seals an RFC 9230 query to the target configured with
  `odoh-target on`; the advertised suite is DHKEM(X25519, HKDF-SHA256)
  0x0020, HKDF-SHA256 0x0001, AES-128-GCM 0x0001, the key id and public key
  match the config, the sealed response decrypts to a positive answer, an
  unknown key id answers 401, and a corrupted ciphertext answers 400.
- Obsolete RDATA: a separate X25/ISDN zone is compared with BIND 9.
- CLI: the shipped `query` command answers the BIND oracle and refuses
  an unknown flag.
- Error reporting: an upstream EDE plus agent domain must produce the
  RFC 9567 report TXT query at the agent.
- Forged answers: wrong-ID and wrong-question upstream responses are
  ignored; the retry's real answer is served and the forged address is not.
- DNS64: `dig AAAA` through a forwarding resolver with `dns64 on` and a
  scripted A-only upstream synthesizes the RFC 6052 address.
- Catalog and blacklist: a producer/consumer pair serves a member zone over
  AXFR, and a blacklist zone answers listed entries with 127.0.0.2.
- Cache behavior: a TTL-1 answer goes stale when the upstream starts
  failing, is served with TTL 30 and EDE 3, and an SOA-backed NXDOMAIN is
  cached without a second upstream query.
- Truncation and header bits: a 512-octet UDP query with an 80-record A
  RRset gets TC, the TCP retry gets every record, CD is copied, and a
  two-question query is FORMERR.
- DoT with `kdig`: a TLS 1.3 query answers `192.0.2.80`, the same port refuses
  cleartext DNS, and AXFR over DoT is refused.
- DoQ with `kdig`: `+quic` query answers `192.0.2.80`, the same port refuses
  cleartext UDP and TCP DNS, AXFR over DoQ is refused, and the strict-TLS
  transfer listener still serves the zone.
- DoQ with `aioquic`: ALPN `doq` handshake and certificate verification,
  one framed query and response per stream, second query on one stream reset
  with `DOQ_PROTOCOL_ERROR` 0x2, zero-length and oversized frames reset with
  0x2, AXFR REFUSED, 16-stream quota returned across 20 sequential queries,
  negotiated idle timeout expiry, four concurrent connections allowed per
  source with the fifth rejected, and no cleartext UDP or TCP DNS answers.
- DoH/3 with `aioquic`: ALPN `h3`; POST and GET `/dns-query` return positive
  DNS answers, a wrong path returns 404, PUT returns 405 with `allow: GET,
  POST`, a `text/plain` POST returns 415, bad base64 returns 400, and the
  same UDP and TCP port answers no cleartext DNS.
- EDNS options: `dig +nsid`, `+cookie`, `+keepalive`, `+ednsopt=19`, and a
  UDP `ANY` (RFC 8482 minimal HINFO) against the authoritative listener.
- ECS: `dig +subnet` through a configured resolver reaches a scripted
  ECS-aware upstream with the trimmed source prefix, and the client sees the
  upstream's scope.
- DDR: a plaintext resolver designates a real DoT or DoH endpoint through
  `_dns.resolver.arpa.`; the client must verify the endpoint certificate
  against the designating resolver's IP SAN with no SNI before it upgrades,
  and the plaintext server has no zone for the test name, so only a verified
  upgrade answers.

The harness uses temporary directories and free ports; it does not modify the
repository.
