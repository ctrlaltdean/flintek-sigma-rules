# caspian-raven-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — Caspian Raven - Malicious Beacon Domain DNS Query

**query:**
- `regiontoday.com`
- `.regiontoday.com`

## file_hashes.yml — Caspian Raven - Known Maldoc or EWS Downloader File Hash

**Hashes:**
- `MD5=5dfa47b84bb4738e7ec7b38c9bf853bb`
- `MD5=4cd50ab93b32ec271abf5d7248a31d8f`

## network_connection.yml — Caspian Raven - Confirmed C2/Tunnel Infrastructure Connection

**DestinationIp:**
- `5.180.20.229`
- `45.11.181.125`
- `185.32.124.201`
- `185.120.78.88`
- `143.20.97.146`
- `46.30.188.124`

## process_creation.yml — Caspian Raven - Word-Spawned Plink Reverse Tunnel or Cloudflared Service Install

**ParentImage:**
- `\WINWORD.EXE`

**Image:**
- `\cmd.exe`

**CommandLine:**
- `plink.exe`
- `\s-R\s+[0-9]{4,5}:`
- `cloudflared.exe service install`

## Sources

- https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/
- https://thehackernews.com/2026/12/russia-linked-caspian-raven-hackers.html
