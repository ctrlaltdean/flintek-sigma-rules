# aof-download-swap — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — AOF/PentestCode Download-Swap Campaign - Bot Callback DNS Query

**query:**
- `moooooooooooops.cv`
- `intelij.cv`
- `msicenterservice.com`
- `mops.to`
- `.moooooooooooops.cv`
- `.intelij.cv`
- `.msicenterservice.com`
- `.mops.to`

## file_event_hashes.yml — AOF/PentestCode Download-Swap Campaign - Known Payload File Hashes

**Hashes:**
- `SHA256=246359a93a19e01aa6e340a8de4aa7991a92a38b7218824d8c975a28f2cfd211`
- `SHA256=989b42a71e0c0f89a5cfe84918886491036f8edbfb54b9a461e118cc70c6f520`

## network_connection.yml — AOF/PentestCode Download-Swap Campaign - C2 IP and Non-Standard Port Connection

**DestinationIp:**
- `48.102.161.144`

**DestinationPort:**
- `406`
- `408`

## process_creation_loader_behavior.yml — AOF/PentestCode Download-Swap Campaign - Loader Relaunch and Hidden PowerShell Spawn

**CommandLine:**
- `IHCHKVJL`
- `-WindowStyle Hidden`
- `-W Hidden`
- `-NoProfile`

**Image:**
- `\powershell.exe`
- `\pwsh.exe`

## Sources

- https://censys.com/blog/agentic-offensive-framework-rom-game-mod-malware
- https://thehackernews.com/2026/12/attacker-uses-ai-to-hijack-five-gaming.html
- https://gbhackers.com/malicious-game-mods
- https://cyberpress.org/hackers-swap-games-for-malware
- https://intel.threadlinqs.com/threat/TL-2026-8964
