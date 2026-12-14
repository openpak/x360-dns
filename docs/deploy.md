# Deploy

Secondary host (145.241.228.207, x86_64), quadlet `deploy/openpak-x360-dns.container`, `Network=host`, listening on
the box's private address 10.0.0.22:53 (systemd-resolved owns only the 127.0.0.x stubs; the primary runs `nn-sssl-dns`,
which is the published unified resolver at `145.241.199.19`).

One-time on the secondary (as root): `deploy/99-openpak-dns.conf` to `/etc/sysctl.d/` (`sysctl --system`), `deploy/x360-dns-fw.sh`
and `deploy/openpak-x360-dns-fw.service` to `/etc/openpak/` and `/etc/systemd/system/` (enable --now). Then
`deploy/x360-dns.hosts` to `~/openpak/deploy/x360-dns.hosts`, the quadlet to `~/.config/containers/systemd/`, and
`systemctl --user start openpak-x360-dns`. Edit the hosts file and restart the unit to change the map without a rebuild.

Verify from outside:
- `dig @145.241.228.207 example.com` from a fresh IP returns `REFUSED` (closed resolver, never recurses for unknown callers).
- `dig @145.241.228.207 xemacs.xboxlive.com` returns `145.241.228.207` (and registers the caller as a known console when `X360_DNS_RECURSION=known`).
- `dig @145.241.228.207 notice.xbox.com` and `dig @145.241.228.207 nexus.passport.com` return `145.241.199.19`.

Players should point their Xbox 360 at OpenPak's unified console DNS (`145.241.199.19`), not directly at the secondary.
53/udp is reachable from the internet; 53/tcp answers on the box (open TCP 53 in the OCI security list for the secondary
if truncation fallback is needed on the secondary directly).

## Process termination

Send `SIGTERM` or `SIGINT` and allow at least ten seconds before forcing a stop.
Close the UDP socket and TCP listener together when the process receives a stop signal.
Check the service logs before retrying interrupted writes.
