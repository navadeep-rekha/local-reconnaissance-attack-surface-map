# Task 03 scope addendum — UNSIGNED
Complete and personally sign before execution. The Task 02 setup-only authorization does not authorize reconnaissance.
- Owner/tester: [your name]
- Exact target: only my local OWASP Juice Shop, 127.0.0.1:3000 inside my Kali VM; actual image digest from Task 02: [fill]
- Authorization window (IST): [actual start and end]
- Required control: all VirtualBox network adapters disabled, no port forwarding, Task 02 isolation check passes, dedicated browser profile, no real data.
- Allowed: read-only guest configuration, single TCP port 3000 local service/version scan, normal HTTP GET and harmless missing-route check, manual UI navigation with synthetic own accounts, inspect headers/cookie metadata, read matching local source files. No automated crawling, no external callbacks, no credential guessing, no exploit or data exfiltration, no other host/port.
- Stop if scope uncertain, any other destination encountered, isolation fails, service becomes unstable, real data appears, authorization expires. Stop activity, record reason, stop lab if necessary. Redact tokens/credentials and never upload raw HAR captures.
- VidyaLab: offline analysis of supplied fictional recording only; no scans against its addresses.
Signature: __________________ Date/time: __________________
