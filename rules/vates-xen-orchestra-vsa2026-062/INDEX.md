# vates-xen-orchestra-vsa2026-062 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — Vates Xen Orchestra Compromise - Post-Exploitation Persistence Artifacts (VSA-2026-062)

**TargetFilename:**
- `/etc/cron.d/zz-ustar`
- `/.ustar5`
- `/.ustar6`

## network_connection.yml — Vates Xen Orchestra Auth-Bypass Attacker Infrastructure (VSA-2026-062 / CVE-2026-133469)

**DestinationIp:**
- `91.211.251.112`

**DestinationPort:**
- `8001`

**DestinationHostname:**
- `ustar3rqxgnskzgnwkgpofgtvxevm6cx3lxdbwt4mndtveqyaohid.onion`
- `.ustar3rqxgnskzgnwkgpofgtvxevm6cx3lxdbwt4mndtveqyaohid.onion`

## Sources

- https://bleepingcomputer.com/news/security/critical-xen-orchestra-auth-bypass-flaw-exploited-to-hijack-vm-servers
- https://thehackernews.com/2026/11/hackers-exploit-critical-xen-orchestra.html
- https://docs.vates.tech/security-advisories/advisories/2026/vates-sa-2026-062/
