# NemesIIS Autohunt Worm — IOC Index

Self-spreading worm exploiting CVE-2026-142748 (NemesIIS IIS/ASP.NET RCE),
disclosed by ESET Research Dec 14–15 2026. Distinct from the broader NemesIIS
mass-exploitation / ransomware / miner coverage elsewhere in this repo
(`rules/nemesiis`, `rules/nemesiis-cve-2026-142748`, `rules/nemesiis-iis-rce`).

## dns_queries.yml

Domains (exact + subdomain, DNS query matching):
- `i.jiancai008.com`
- `ftp.jiancai008.com`
- `jiancai008.com` (and any `*.jiancai008.com` subdomain)
- `i.zhzy999.net`
- `zhzy999.net` (and any `*.zhzy999.net` subdomain)
- `x.trustx.cc`
- `trustx.cc` (and any `*.trustx.cc` subdomain)

## proxy_requests.yml

Payload download (host + path `/sys/iis.exe`):
- `i.jiancai008.com/sys/iis.exe`
- `i.zhzy999.net/sys/iis.exe`
- `x.trustx.cc/sys/iis.exe`

C2 reporting endpoint (host + path `/iispost.php`):
- `x.trustx.cc/iispost.php`

## file_event.yml

File hashes (SHA-1):
- `sihosts.exe` — `DC7354F29D4C16DD1311F0FE6CCA734D297C321B`
- `iis.exe` — `9F958B7BC46E3F8CBF64A56523D261524F4F1D6E`

## Non-indicators

- `ipdeny.com` — legitimate IP-zone-list service abused by the worm for
  target selection. Do not blocklist.

## Sources

- ESET Research (X), Dec 14 2026: https://x.com/ESETresearch/status/2132531261348487376
- ESET Research (Infosec.Exchange mirror): https://infosec.exchange/@ESETresearch/117785889975120696
- SecurityAffairs, Dec 15 2026: https://securityaffairs.com/205607/hacking/eset-identified-a-self-spreading-worm-that-exploits-the-nemesiis-vulnerability.html
- hackuritate.ro: https://hackuritate.ro/malware-nemesiis-autohunt-vizeaza-servere-iis-din-108-tari-inclusiv-romania
- it-administrator.de: https://it-administrator.de/microsoft-iis-nemesiis-schwachstelle-wurm
- atlabyte.com: https://atlabyte.com/en/news/eset-nemesiis-worm-exploits-critical-asp-net-flaw-to-attack-iis-servers-more-than-289100-attempts-recorded
- LavX News: https://news.lavx.hu/article/self-spreading-worm-exploits-critical-asp-net-rce-flaw-to-infect-microsoft-iis-servers

**Note:** All IOCs trace to a single primary source (ESET Research); every
secondary article above cites ESET directly. No independent vendor has yet
published separate confirmation of this specific worm's infrastructure.
