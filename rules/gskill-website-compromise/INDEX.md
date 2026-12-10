# gskill-website-compromise — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — G.SKILL Website Compromise Malware Infrastructure DNS Query

**QueryName:**
- `gskill.cfd`
- `gskill.cfd.`
- `privatel11ayer.com`
- `privatel11ayer.com.`
- `kidscollage128.live`
- `kidscollage128.live.`
- `.gskill.cfd`
- `.gskill.cfd.`
- `.privatel11ayer.com`
- `.privatel11ayer.com.`
- `.kidscollage128.live`
- `.kidscollage128.live.`

## file_event.yml — G.SKILL Website Compromise Known Hash and Persistence Artifact Match

**Hashes:**
- `39f6c5737ccb3339a2964a38694c80492c095da069294eca2b9ee38e84a3b830`
- `bf878c05d10404c1f778c4e72771f7dd3d5488e008ad1c1ad80fd6e21f556d29`
- `9ee40187db95128483518fb102b432e15ee9383c404342733c666a8d11d3d281`

**TargetFilename:**
- `TechMaxliteTechSoft`
- `\PiCoor.exe`
- `gskill03.txt`

## network_connection.yml — G.SKILL Website Compromise Malware Infrastructure IP Connection

**DestinationIp:**
- `91.219.238.66`

## proxy_requests.yml — G.SKILL Website Compromise Malware Infrastructure Proxy Request

**c-uri-host:**
- `gskill.cfd`
- `gskill.cfd.`
- `privatel11ayer.com`
- `privatel11ayer.com.`
- `kidscollage128.live`
- `kidscollage128.live.`
- `.gskill.cfd`
- `.gskill.cfd.`
- `.privatel11ayer.com`
- `.privatel11ayer.com.`
- `.kidscollage128.live`
- `.kidscollage128.live.`

## Sources

- https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/
- https://web.archive.org/web/20261204215758/https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/
- https://www.reddit.com/r/cybersecurity/comments/1ycwdnt/official_gskill_serves_hijackloader_malware_as_of/
- https://intel.threadlinqs.com/threat/TL-2026-7542
