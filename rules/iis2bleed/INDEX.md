# IIS2Bleed (CVE-2026-145705) — IOC Index

Plain-text index of every indicator referenced by the Sigma rules in this
folder. See `/vault/Hermes/Reference/IIS2Bleed CVE-2026-145705 Active
Exploitation (Dec 2026).md` for full campaign context.

## network_connection_c2.yml (level: critical — confirmed operator infrastructure)

- 172.86.118.64 — Operator A primary server (kit on :80, tools on :8081, chisel callback on :443) — AS14956 RouterHosting, US
- 172.86.118.94 — Operator A second server, same kit (Mimikatz staged at hxxp://172.86.118[.]94:8081/mimikatz.exe)
- 216.126.224.95 — Operator A default staging/hash-dump destination
- 223.165.4.130 — Operator B task/orchestration server — AS136258 BrainStorm Network, Taiwan (actual probe traffic egresses via rotating JP/KR residential VPN, not this IP)

## network_connection_lowconf.yml (level: medium — single-source)

- 85.155.15.3 — third unrelated server holding IIS2Bleed output files (leak73.log / leak73.bin); Spain-registered; not confirmed as either operator's infrastructure

## process_creation.yml (level: high)

- Parent/child: w3wp.exe spawning cmd.exe or powershell.exe
- Commandline substrings: `certutil -urlcache -split -f`, `certutil -decode`, `reg save HKLM`, `esentutl /y /vss`, `net group "Domain Admins"`
- schtasks.exe with `/create` + task name containing `chp`
- net.exe/net1.exe with `user` + `svcprobe1` + `/add` (account creation)

## webserver.yml (level: medium)

- URI stem containing `WEB~1.CON` (8.3 short name for web.config)
- User-Agent containing `iis2bleed-audit/2.0`
- GET `/_IISSTART.png` or `/iisstart.png` with a `Range` header present

## Non-rule behavioral indicators (not expressed in these Sigma rules — note only)

- IIS W3C log codes 404.5 / 404.7 / 404.3 (mitigated-staging signatures)
- Win32 status 0 (short name exists) vs 2 (guess) on short-name 404s
- "Impossible range" 206 reply: `Content-Range: bytes N-(N-2)/size`
- Windows Event ID 1001, BugCheck 0x3B or 0x12E
- gsocket / gs-netcat processes (internal lateral-movement case)
- Multi-range HTTP/2 or HTTP/3 traffic between internal hosts that normally speak HTTP/1.1 only

## Sources

- https://www.lupovis.io/blog/iis2bleed-attacker-toolkits-60488-targets-five-request-probe
- https://www.lupovis.io/blog/iis2bleed-inside-the-network-internal-iis-servers
- https://github.com/ionsec/iis2bleed-detector
- https://www.bleepingcomputer.com/news/microsoft/microsoft-flags-windows-iis2bleed-flaw-as-actively-exploited/
- https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/
- Microsoft Security Update Guide: CVE-2026-145705, CVE-2026-142748
