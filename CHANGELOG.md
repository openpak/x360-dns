# Changelog

## v0.2.1 — 2026-12-14

- Handle termination during service restarts. Close the UDP socket and TCP listener together when the process receives a stop signal.

## v0.2.0 — 2026-11-29

- **No longer an open resolver (`openpak/prds#169`, matching `#81`):** default `X360_DNS_RECURSION=known` (never `open`), bounded 48h in-memory known-console gate (no client IP logging), per-prefix UDP rate limiting with `TC=1` slip, amplification type refusal, and 1232-byte UDP truncation clamp.

## v0.1.1

- Deploy docs: live on the secondary, TCP 53 note.

## v0.1.0

- Xbox 360 console DNS: Xbox Live names to the OpenPak boxes, everything else forwarded.
