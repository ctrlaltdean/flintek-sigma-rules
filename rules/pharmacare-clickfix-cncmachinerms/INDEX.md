# pharmacare-clickfix-cncmachinerms — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — PharmaCare ClickFix CNCMachineRMS DNS Queries

**query:**
- `filemanager-gdrive.us.com`
- `indexgatecdn.us.com`
- `rest-api-tokensanitaized.us.com`
- `secureapi-token.us.com`
- `speed-rankeer-east.com`
- `.filemanager-gdrive.us.com`
- `.indexgatecdn.us.com`
- `.rest-api-tokensanitaized.us.com`
- `.secureapi-token.us.com`
- `.speed-rankeer-east.com`

## process_creation.yml — ClickFix Windows Run Clipboard-Paste Execution (PharmaCare Lure)

**ParentImage:**
- `\explorer.exe`

**CommandLine:**
- `powershell`
- `mshta`
- `-windowstyle hidden`
- `-w hidden`
- `-enc `

## proxy.yml — PharmaCare ClickFix CNCMachineRMS Proxy/HTTP Requests

**c-uri:**
- `^https?://([a-zA-Z0-9-]+\.)?filemanager-gdrive\.us\.com(/|:|$)`
- `^https?://([a-zA-Z0-9-]+\.)?indexgatecdn\.us\.com(/|:|$)`
- `^https?://([a-zA-Z0-9-]+\.)?rest-api-tokensanitaized\.us\.com(/|:|$)`
- `^https?://([a-zA-Z0-9-]+\.)?secureapi-token\.us\.com(/|:|$)`
- `^https?://([a-zA-Z0-9-]+\.)?speed-rankeer-east\.com(/|:|$)`

## Sources

- https://www.privacyaffairs.com/fake-pharmacare-guide-malware/
- https://cyber.hendryadrian.com/article/20339/researcher-says-fake-pharmacare-guide-emails-used-hijacked-b-c-benefits-accounts-to-deliver-malware
