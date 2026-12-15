# mailbird-next-trojanized-installer — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — Mailbird Next 4.38.2 Trojan - Primary C2 DNS Query (bleakmidnight.com)

**query:**
- `bleakmidnight.com`
- `.bleakmidnight.com`

## dns_queries_secondary.yml — Mailbird Next 4.38.2 Trojan - Secondary RustDesk Domain DNS Query (lower confidence)

**query:**
- `addwfdf.jkiuy.shop`
- `.addwfdf.jkiuy.shop`

## file_event.yml — Mailbird Next 4.38.2 Trojan - Known Payload Hash Match

**Hashes:**
- `67d9798210bc4cd697856a794d58589d9a2209254bf036e773c282ab328ce91a`
- `0e8f640045571efc26502970826315aeaaa2719551dfd46f57c8e7da5277aade`

## proxy_network_connection.yml — Mailbird Next 4.38.2 Trojan - bleakmidnight.com C2 URL/Path Request

**c-uri:**
- `^(https?|wss?)://bleakmidnight\.com/(handle/exe/status|handle/exe|data|viewer/post|viewer/ctl)(\?.*)?$`

## Sources

- https://nextsupport.getmailbird.com/hc/en-us/articles/45749954894359-Security-notice-Mailbird-Next-for-Windows-4-38-2
- https://rogueauthority.org/mailbird-4-38-2-supply-chain-signed-dll
- https://shadowmap.com/threat-intel/mailbird-next-installers-malware/
