# mitel-micollab-misa-2026-0015 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — Mitel MiCollab AWV Attacker C2 Domain Query

**query:**
- `204-76-203-204.sslip.io`
- `freeware-peter-desktop-parker.trycloudflare.com`

## network_connection.yml — Mitel MiCollab AWV Confirmed Attacker IP Connection

**DestinationIp:**
- `204.76.203.204`
- `204.76.203.216`

## network_connection_recon.yml — Mitel MiCollab AWV Single-Source Probe Source IP

**SourceIp:**
- `188.191.144.63`

## proxy_requests.yml — Mitel MiCollab AWV Exploitation Web Request Pattern

**cs-uri-stem:**
- `/awcuser/cgi-bin/vcs_conf_schedule`
- `/pictures/`
- `.asp`
- `.jsp`

## Sources

- https://kyberkit.com/en/articles/mitel-micollab-awv-exploited-flaws-misa-2026-0012
- https://mmrma.org/cybernotice
- https://lupovis.io/blog/mitel-micollab-awv-exploitation-active-directory
- https://intel.threadlinqs.com/threat/TL-2026-8815
