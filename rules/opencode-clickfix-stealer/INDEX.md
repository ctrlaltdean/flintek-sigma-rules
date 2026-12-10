# opencode-clickfix-stealer — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — OpenCode ClickFix Stealer - Malicious DNS Query

**query:**
- `wln.ink`
- `macbookboost.pro`
- `macosboost.pro`
- `doghodl.com`
- `.wln.ink`
- `.macbookboost.pro`
- `.macosboost.pro`
- `.doghodl.com`

## file_event.yml — OpenCode ClickFix Stealer - Known File Hashes

**Hashes:**
- `138386e8b4363a5fed9e2cb4a0614589241172633439c6f970abccc6b23eccd4`
- `64cf02d9ee87bf0748fc8f7d9a6d7fb741e5f68c2644186c3bc29719decdc998`
- `4066a01d6bd9119bc2f99812e2c9d4824d1679103686f5dc25f5bee66deda2ee`
- `ba8ca9e5dd7a27baeef6eb94a08dd0ba8d8f8a01d945c987f656b53f522acd57`
- `0d0ec67ee49d35e22089ec55abffb62ed4a86ef2d2941a87af5a315e2a581de7`

## process_creation.yml — OpenCode ClickFix Stealer - Attacker Task Runner Execution

**Image:**
- `\PDFViewer\opencode.exe`

**CommandLine:**
- `OPENCODE_CONFIG`
- `prompt.md`
- `prompt-default.json`

## proxy_requests.yml — OpenCode ClickFix Stealer - C2 HTTP/WebSocket Requests

**cs-uri-stem:**
- `/i`
- `/p`
- `/u`
- `/ws/core`

## Sources

- https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
- https://cybersecuritynews.com/hackers-hijack-opencode-ai-agent/
- https://community.gurucul.com/articles/ThreatResearch/ClickFix-campaign-targets-crypto-users-9-12-2026
