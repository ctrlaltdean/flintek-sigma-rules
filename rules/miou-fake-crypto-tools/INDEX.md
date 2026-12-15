# MIOU Fake Crypto Tools / MCP Server Campaign — IOC Index

Plain-text reference for every indicator used in `rules/miou-fake-crypto-tools/*.yml`,
plus durable CTI indicators (wallets, repo/account names) that are **not**
encoded as Sigma rule conditions because they are not fields present in
standard EDR/SIEM process, file, or network telemetry. See the vault note for
full context: `MIOU - Fake Crypto Tools and MCP Server Supply Chain Campaign (Dec 2026).md`.

## dns_queries.yml
Domains (exact + subdomain):
- api.failproxy.space
- api.nailproxy.space
- shaftgaft.click
- spellmarketplace.club

## proxy_requests.yml
Hosts (gated, require BOTH host and path):
- api.failproxy.space, api.nailproxy.space (+ subdomains)
Paths:
- /api/v1/auth/session
- /api/v1/data/sync

## network_connection.yml
- 62.60.226.113:6673 (Beretta exfil; ThreatFox-tagged StealC infra since 2025-12-15)
- spellmarketplace.club (+ subdomains), fallback exfil domain
- Gated on Initiated: true (requires outbound-initiated connection telemetry)

NOT included as standalone indicators: 104.21.0.1, 172.67.0.1 — these are
shared Cloudflare relay IPs the loader uses as a DNS-fallback resolve target;
alert on them only in combination with the domains above, never alone.

## process_creation.yml
- Stdin stager pattern: python.exe parent → python.exe child, command line
  containing `sys.stdin.buffer.read()`
- PowerShell C2 handshake: `powershell.exe -NoProfile ... Invoke-RestMethod`
  against api.nailproxy.space / api.failproxy.space (regex-gated to the
  scheme-authority position, rejects userinfo-trick URLs; see rule
  falsepositives for a documented residual edge case around nested/embedded
  URLs)
- Clipper launch: `rundll32.exe ...msedgeview.dll,#3`

## file_event.yml
SHA-256 hashes (17 total; requires hash-enriched file-creation telemetry):

Nov/Dec 2026 wave + Feb 2026 samples:
- 707e89148589beeb0d1602cc080ae609bc4203b0fd074e80bf8f23159588c0ee (stage-3 sample)
- b6abbfece488080e23f5498ecf006ec02de9fa98b74ce3c385c53a0696ec0e0c (msedgeview.dll clipper)
- 5ce53eeac3aedcfaf5b593b53a53f59217f880331413f3da30b6966b25f1e4df (inner loader)
- df45c54acdbae4012635efd9a89395484640f2c1a55f86ac0c6b2e90c54a96ff (stage 4, layer 1)
- c278e576e253a59ab7f34005b7fb175d98c2b95dee345e643b33e8ecb8f20c90 (MIOU container)
- 1efc29cbd68b9cceb158dbd1632f682766a706f40d47464afec395c9dad4eb35 (Beretta image)
- eeff7b96019a65fa4518da67a4bc39e496d3c6f7a327081775140ac8a1ca5b97 (Chrome helper DLL)
- 5726b610b8df672e55f1368d32327b9c93fbe4734c3ded8307a4b4d3b927b9b1 (Feb 2026 dropper, shaftgaft.click)
- 8844cc2e2b41c0058504aafaf3382b610d6fa43fab10491f92ba432bc4f30aba (msedgeview.dll clipper, Feb 2026 build)

March-April 2026 "nailproxy" wave (per Zehentleitner):
- 251037ceebfbacd419b663ebcf0e01ec80a2c46dbfc85f66492c8585b481fb8c (stage-2 loader, sysconf.exe)
- c27590c766583599eac98ed3e20c54e49c792be409f126577e7475294affac1f (stage-3 msedgeview.dll)
- 155dc73761ebaab0e4f5c0e18cf09dbd5728ce61361db218a5727355ca8adc1a (sibling loader)
- 54111f7e5f7aa425704fb45bf79d4e354cfb959f2c22aee6cbb79730d5a6a3aa (utils/bootstrap.py)
- b3668182408c4078e20c04d03a04804bc9640238361af9a15d44c3950192eedc (utils/http.py)
- 041f48d92b7b410c93c83d8352e3b0c18ca2e10dfce8cbc38748ab862b08982e (utils/integrity.py)
- 37380d20800d196e3a20fc98fba80d1365a63acbf9dadad7debc48e157520edd (utils/__init__.py)
- c5866b202eb5fc7009ee045952d893c1b373d965f9491f8502075de11c132d62 (run.bat)

File path indicator:
- %LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll

## registry_event.yml
- COM hijack: HKCU\Software\Classes\CLSID\{D9144DCD-E998-4ECA-AB6A-DCD83CCBA16D}\InprocServer32\(Default)
  pointing at msedgeview.dll, gated to a normalized per-user hive prefix
  (HKU\ or \REGISTRY\USER\)

## Indicators NOT encoded as Sigma rules (documented here for reference/correlation only)

These are durable CTI indicators for attribution, blockchain tracing, and
takedown requests — they are not fields in process/file/network/registry
telemetry and cannot be expressed as Sigma detection logic.

### Clipper wallet addresses (5 of 23 tracked; received ~$114,500 total)
- ETH: 0xcEBDCBA0a42B2dE9Be38c48d648471C672C007C1
- TRON: TL1417xeaNrvU6La3N5Vgpye1e47i4zHUv
- SOL: 2UoxbkKwhZSvEtTUzWf9aghXi1LJgsgpGApxvFpSdvf3
- LTC: ltc1q36llsr6s3n4c8ur6g0prf8c9l0gs7ufwdakmng
- BTC: bc1q00h2kl4uvwcvzp7zdl80yx97f0p8jv450qdzwc

### Mutex (host artifact, correlative — same across Feb/April/Nov-Dec 2026 samples)
- Local\{8F6E2A14-C9D1-4bdd-B8CF-92F04E6B3E9F}

### Malicious GitHub repos/accounts (examples; full list of 1,350+ on opensourcemalware.com under the `miou` tag — too large/fast-churning to enumerate here)
- Gurenduben/Gram-Fake-Balance (new "Gram" lure, found in Pass 3, 2026-12-14)
- ninamorozov1982/Aster-Dex-Airdrop-Tracker (parent repo, forked repeatedly in Pass 3)
- else24/kalshi-market-bot, crimsonfox2000/polymarket-prediction-bot,
  semrincaballero/Polymarket-Prediction-Bot (Sep-Oct 2026 gap-period activity)
- Removed March-April 2026 "nailproxy wave" repos: gesine1541ro7/UNICORN-Binance-WebSocket-API,
  gesine1541ro7/TurnKey-Auto-Bot, lucija8320nhung4/HacxGPT, MarCmcbri1982/KawaiiGPT,
  Kaleighc793/freqtrade-bot, Janis174756/Binance-Futures-Trading-Bot,
  lauraevz6y70/gnark-crypto, Jamie3t1991/BeraChainTools, FrankDavis236869/spyder-osint,
  CrystALqsxvk39/Python-Bitcoin-Utils, Courtneybake80/Polyseed-Monero,
  courtneyb8345/pharos-automation-bot, Della38840/Robinhood,
  charlo1492charlo14928/openfi-bot, charlo1492charlo14928/NFT-Yield-Farming,
  Giuditta8/Uomi-Testnet, Jessica74016/CVE-2025-8088,
  fernandez81188studio/SORA2-Watermark-Remover, Annehuqr0Craft96/Mitosis-Farm

## Sources
- Apiiro (2026-11-26): https://apiiro.com/blog/malicious-mcp-servers-miou
- Apiiro IOC repo: https://github.com/apiiro/miou-detection
- StepSecurity (2026-12-04): https://www.stepsecurity.io/blog/miou-malicious-mcp-servers-after-disclosure
- OpenSourceMalware (2026-12-15 update, "Pass 3"): https://opensourcemalware.com/blog/miou-malware-fake-tools
- The Hacker News: https://thehackernews.com/2026/12/fake-mcp-servers-on-github-target.html
