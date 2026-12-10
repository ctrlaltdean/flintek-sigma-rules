# lawfulrat-macos-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — LawfulRAT macOS RAT - Relay Domain DNS Query

**query:**
- `ministryofsound2026.digital`
- `serevantaitalio.pro`
- `.ministryofsound2026.digital`
- `.serevantaitalio.pro`

## filehash.yml — LawfulRAT macOS RAT - Known File Hashes

**Hashes:**
- `ba13b482dcce907cabd1650215085addc929b6aaf5de487e5839ce05267ed390`
- `10ac82920e7ade71c8b9d654073a968386ae5117b9c9b85ea783c9c1f6214fb5`
- `2d0bbf1352cf8d7395eacb7c4bf8b53fe56690bdcbb58ca66548ea7c4dc2364a`
- `19f19d82b01c6f00630fb961938403890f4b77a29af37ff725b7b6554d7e6e9a`
- `071b74b0b46000f898d7073d87389c9c076c561c689b4bc8aebd742c16993e43`

## persistence_artifacts.yml — LawfulRAT macOS RAT - Persistence Artifacts (LaunchAgents, Git Hooks, App Support)

**TargetFilename:**
- `/Library/LaunchAgents/com.apple.updateservice`
- `/Library/Application Support/com.apple.updateservice/`
- `/.githooks/`
- `post-checkout`
- `pre-commit`
- `post-merge`

## Sources

- https://www.jamf.com/blog/lawfulrat-macos-rat/
- https://www.bleepingcomputer.com/news/security/new-macos-malware-hides-remote-access-behind-virtual-display/
- https://intel.threadlinqs.com/threat/TL-2026-7702
