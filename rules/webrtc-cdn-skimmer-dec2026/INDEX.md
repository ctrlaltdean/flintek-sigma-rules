# webrtc-cdn-skimmer-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — WebRTC Card-Skimmer Campaign - Malicious C2 Domain Resolution

**query:**
- `topadi.com`
- `lowes.bigbullmarketing.com`
- `bigbullmarketing.com`
- `.topadi.com`
- `.bigbullmarketing.com`

## dns_queries_bonto_page.yml — PartyLine Card-Skimmer Campaign - bonto.page DNS Resolution

**query:**
- `bonto.page`
- `.bonto.page`

## file_event_loader_hash.yml — WebRTC Card-Skimmer Campaign - Fake Vue Loader File Hash

**Hashes:**
- `c96423e1cf2b1296e27ee61685f16154839366bdbf9b973cb090892b314633d2`

## network_connection.yml — WebRTC Card-Skimmer Campaign - C2 Network Connection

**DestinationIp:**
- `89.116.171.109`
- `89.117.134.66`

## network_connection_partyline_c2.yml — PartyLine Card-Skimmer Campaign - New C2 Network Connection (Dec 23 Rebuild)

**DestinationIp:**
- `31.222.250.138`

**DestinationPort:**
- `45179`

## proxy_requests.yml — WebRTC Card-Skimmer Campaign - jsDelivr GitHub-Path Abuse

**c-uri:**
- `/gh/fs82g9omml/`

## Sources

- https://thehackernews.com/2026/12/hackers-abuse-jsdelivr-and-lowes-cdns.html
- https://blog.report-uri.com/magecart-hits-the-fortune-100-lowes-infected-with-a-payment-card-skimmer/
- https://corgea.com/research/userway-widget-webrtc-card-skimmer-supply-chain-december-2026
- https://www.reflectiz.com/blog/webrtc-skimmer-github-jsdelivr/
- https://guard.io/labs/partyline---the-card-skimming-crew-behind-papercut-on-300-payment-pages
- https://hol.org/blog/jsdelivr-webrtc-skimmer
- https://intel.threadlinqs.com/threat/TL-2026-8693
