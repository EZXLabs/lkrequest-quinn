# Security Backports

The lkrequest fingerprint fork retains its existing transport behavior and
backports the following upstream security fixes:

| Advisory | Upstream commits | Local package |
| --- | --- | --- |
| RUSTSEC-2026-0524 | `74c33ff75281d7751488e410e21e4f030782b655`, `a6e78d1c8bf28630f1e92fbcc38f60e0a134b01a` | quinn-proto 0.11.19 |
| RUSTSEC-2026-0523 | `3eb7465d9e11d7a245e99cde1a4eb872ec26d264` | quinn-proto 0.11.19 |
| RUSTSEC-2026-0538 | `6862d3dcc9a9333fc4160481b3e5e5d154d4dd36` | quinn-udp 0.5.16 |

Initial packets reject tokens that leave insufficient frame space, including
room for CONNECTION_CLOSE when ACKs are pending. Peer bidirectional stream IDs
in MAX_STREAM_DATA obey the negotiated stream limit. The single-message Unix
receive loop resets its header each attempt and checks errors before MSG_TRUNC.

Upstream regression tests are retained alongside the changes. The UDP helper
is also testable on Linux; native Apple/BSD validation remains separate.
These package versions identify security-backported forks, not unmodified
upstream releases.

## Endpoint Lifecycle Backports

The fork also includes these upstream maintenance fixes without changing
packetization or browser fingerprint policies:

| Fix | Upstream commit |
| --- | --- |
| Remove issued local CID when TLS session initialization fails | `098535832c1c3c2f5208e2705718601847769d1b` |
| Notify parked idle waiters when the endpoint driver is dropped | `f97fb5aa7f86a7d25c970bad67c4852fd7232da5` |

Regressions cover nonzero CID retention, short-CID admission exhaustion,
zero-CID and invalid-address controls, driver-drop notification and ordinary
close. RESET cancellation coverage remains a control; no RESET behavior was
changed. lkrequest additionally tests repeated failing requests through its
public Session API with a shared endpoint.
