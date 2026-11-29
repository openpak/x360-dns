# Protocol: x360-dns

Plain DNS (RFC 1035) over UDP and TCP on port 53, A records only.

## Names

The map is a hosts-style file: `<ipv4> <name> [<name>...]`, `#` comments. Names are matched case-insensitively.
`deploy/x360-dns.hosts` is a copy of the compiled-in `internal/dns/hosts.txt` (a test keeps them equal).

Secondary (145.241.228.207: kdc, gateway, xexds): `xemacs`, `xeas`, `xetgs`, `xexds` `.xboxlive.com`.

Primary (145.241.199.19, Traefik), served today: `xncsi`, `progress`, `profile`, `content`, `xuacs`,
`xnotify-production-origin` `.xboxlive.com`; `notice.xbox.com`; `nexus.passport.com`; `login.live.com`.

Primary, NOT served yet (found in XAM 17559 strings or the handoff notes): `sts.xboxlive.com`, `xam.xboxlive.com`,
`xlink.xboxlive.com`, `msac.xboxlive.com`, `macs.xbox.com`. They resolve to the primary so a console fails against
OpenPak rather than reaching Microsoft.

## Behaviour

- Mapped name, `IN` class, `A`: one authoritative answer, TTL 30, and registers the client source as a known console.
  Other `IN` types (except `ANY`): authoritative empty `NOERROR` (NODATA), never forwarded to upstream.
- `ANY`: `REFUSED` for every name (mapped or unmapped). Non-`IN` classes: `REFUSED`. Non-`QUERY` opcodes: `NOTIMP`.
- Unmapped name: amplification-prone types (`TXT`, `SPF`, `NULL`, DNSSEC types, zone transfers, `MAILA`/`MAILB`) are
  `REFUSED`. Other types are forwarded to `X360_DNS_UPSTREAM` **only** when `X360_DNS_RECURSION=known` and the source
  is a known console (or loopback), or when `X360_DNS_RECURSION=open` is explicitly set. Unknown sources (and all
  sources when `X360_DNS_RECURSION=off` or `X360_DNS_UPSTREAM` is empty) receive `REFUSED` with only the question
  echoed. Upstream failure gives `SERVFAIL`.
- UDP queries are rate-limited per `/24` (IPv4) or `/56` (IPv6) prefix with BIND-style slip (`TC=1` empty answer).
  Oversized recursive UDP replies (past 512 B without EDNS, clamped to `X360_DNS_RECURSIVE_MAX_UDP`, default 1232 B)
  return `TC=1` empty so clients retry over TCP.
- TCP is length-prefixed and not rate-limited; a truncated UDP reply makes the client retry over TCP.
