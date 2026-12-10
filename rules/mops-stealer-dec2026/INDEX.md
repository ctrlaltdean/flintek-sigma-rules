# mops-stealer-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — Mops Stealer - C2 Domain DNS Query (All Known Versions)

**query:**
- `moooooooooooops.cv`
- `mops.to`
- `mopsikimilie.cc`
- `mopsteam.cc`
- `lavlavlavlavlavlav.duckdns.org`
- `.moooooooooooops.cv`
- `.mops.to`
- `.mopsikimilie.cc`
- `.mopsteam.cc`
- `.lavlavlavlavlavlav.duckdns.org`

## file_hashes.yml — Mops Stealer - Known Installer, Lure ZIP, or Plugin File Hash

**Hashes:**
- `SHA256=548bf4f4baf538e7edab61afa5d56aa0e7fd1b55c23dae3b0670b1a9a66d6a53`
- `SHA256=60fe35cc4c8c98b0b80e1ca9e0b6e65f5756ce9ce4cc8b5600b5a2e0e83e6b97`
- `SHA256=750e3f807449dcd4109e959f2e22afabe73e46462490bb69b4bfad775e56350f`
- `SHA256=83923ae73da008cd76e3691a1c69e8214651c9cf43e2eee556f6226ca7df751b`
- `SHA256=9cfbc29f6d8e2487da7a477186963b8c1074b506e1251902c00b87f027af6b3a`
- `SHA256=a368b2b15d11b59e0537872a7bed1d1e8991eeb8ba8a2937664a024f12564c03`
- `SHA256=aa64424af66c313048a5a3e4b6ab105cc68a1e18838e2716ba3daaee9da390af`
- `SHA256=b59f92f38089dcf42f61ea152a976f8a4dea657a73146ace21d20ca5cd28f8a4`

## network_connection.yml — Mops Stealer - C2/Exfil IP Connection

**DestinationIp:**
- `192.162.199.167`

## Sources

- https://cyber.hendryadrian.com/article/21056/3-560-github-repositories-used-to-distribute-mops-stealer-through-fake-downloads
- https://stepsecurity.io/blog/mops-stealer-detection-claude-developer-machines
