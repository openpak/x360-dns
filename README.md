# Xbox 360 Console DNS

OpenPak's Xbox 360 DNS server on the secondary host. The primary unified console resolver (`nn-sssl-dns`,
`145.241.199.19`) serves Xbox 360 consoles directly; `x360-dns` remains a locked-down secondary resolver for
testing and fallback.

| | |
| --- | --- |
| Network | Xbox 360 |
| Role | Closed console DNS (53/udp + 53/tcp): answers mapped Xbox Live hostnames for everyone, recurses other names only for known consoles |
| Depends on | `golang.org/x/net/dns/dnsmessage` (vendored) |
| Image | `ghcr.io/openpak/x360-dns` |
| Licence | AGPL-3.0-only |

## What it serves

`A` queries for the names in the hosts file (`internal/dns/hosts.txt`, compiled in; `X360_DNS_HOSTS` points at an
override read at start). Other `IN` query types (such as `AAAA`) for mapped names return empty `NOERROR` without
contacting upstream. Answers carry a 30 s TTL; each answered name is logged at most once a minute (no client IP is
ever logged).

### Closed resolver

`x360-dns` is never an open recursive resolver:

- `X360_DNS_RECURSION` defaults to `known` (`known`, `off`, or `open`). In `known` mode, unmapped names are
  recursed to `X360_DNS_UPSTREAM` (default `1.1.1.1:53`) **only** for a source (IPv4 `/32`, IPv6 `/64`) that has
  already queried one of our mapped names within `X360_DNS_KNOWN_TTL` (default 48 h, memory only, bounded by
  `X360_DNS_KNOWN_MAX`, default 100 000), plus loopback. Every other caller receives `REFUSED` with only the
  question echoed (zero amplification). In `off` mode, every unmapped name is `REFUSED`.
- `ANY` is refused for every name. Amplification-prone types (`TXT`, `SPF`, `NULL`, `DS`, `RRSIG`, `NSEC`,
  `NSEC3`, `NSEC3PARAM`, `DNSKEY`, `CDS`, `CDNSKEY`, `AXFR`, `IXFR`, `MAILA`, `MAILB`), non-`IN` classes and
  non-`QUERY` opcodes are refused without contacting upstream.
- UDP is rate-limited per prefix (`/24` IPv4, `/56` IPv6; `X360_DNS_RATE=20`, `X360_DNS_BURST=200`,
  `X360_DNS_SLIP=2`). Oversized recursive UDP replies (past 512 B without EDNS or `X360_DNS_RECURSIVE_MAX_UDP`,
  default 1232 B) return an empty truncated (`TC=1`) answer so clients retry over TCP.

## Run

```sh
GOWORK=off go run -mod=vendor ./cmd/x360-dns     # X360_DNS_ADDR defaults to :53
```

## Docs

- [Protocol](docs/protocol.md)
- [Deploy](docs/deploy.md)

## Licence

AGPL-3.0-only. See [LICENSE](LICENSE).
