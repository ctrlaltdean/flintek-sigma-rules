# cita-lab-tradertraitor — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_doppel_singlesource.yml — CITA Lab TraderTraitor - Additional Single-Source Subdomains (Doppel)

**query:**
- `admin.citalab.com`
- `admin.citalab.net`
- `fortivpn.citalab.com`
- `openvpn.citalab.com`

## dns_queries.yml — CITA Lab TraderTraitor Front Company - Malicious Domain DNS Query

**query:**
- `citalab.com`
- `citalab.net`
- `.citalab.com`
- `.citalab.net`

## network_connection.yml — CITA Lab TraderTraitor - Suspected Infrastructure IP Connection

**DestinationIp:**
- `18.139.14.158`
- `13.215.43.44`
- `98.142.252.143`

## proxy_requests.yml — CITA Lab TraderTraitor - Malicious "Skills Test" Repo Clone URL

**c-uri-host:**
- `git.citalab.com`
- `git.citalab.net`

**c-uri-path:**
- `/be_lead/custody-flow.git`

## Sources

- https://www.doppel.com/blog/decade-old-domain-weeks-old-company
- https://prod-cms.doppel.com/sites/default/files/static/secr/DoppelSECR_TAR_Crypto-Industry_TraderTraitor-CITA-Lab-Recruiter-Lure_18DEC2026.pdf
- https://www.ic3.gov/PSA/2026/PSA261217
- https://www.theblock.co/news/regulation/2026-12-18-fbi-tradertraitor-fake-company-north-korean-thefts-456080
- https://therecord.media/fbi-warns-of-fake-cita-lab-company-operating-as-north-korean-front
