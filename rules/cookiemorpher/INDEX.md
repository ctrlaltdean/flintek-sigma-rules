# cookiemorpher — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — CookieMorpher Reported Infrastructure DNS Query

**query:**
- `staticvpn.us`
- `test.staticvpn.us`
- `ntp.nexusvpn.cloud`

## file_event.yml — CookieMorpher Reported Artifact SHA256 Hashes

**Hashes:**
- `SHA256=b9b717ee96019dc1614621852a01db1f4d6c12c754fab0ca20e86921f593d12f`
- `SHA256=588aa7c40c2d6c51e684182cfc1a4027be56d73ce3a3821d669893dcbd32b602`
- `SHA256=12ded0267696642eea8ef240b56d260def223a4485ea996c4e5ff718773d399f`

## process_creation.yml — CookieMorpher PSAG Loader And Post Exploitation Commands

**Image:**
- `\schtasks.exe`
- `\netsh.exe`
- `\findstr.exe`
- `\cmd.exe`
- `\powershell.exe`
- `\pwsh.exe`

**CommandLine:**
- `/Create`
- `/TN`
- `PSAG`
- `/SC ONLOGON`
- `advfirewall`
- `firewall`
- `add`
- `rule`
- `PSAG-P-`
- `lssza4b6`
- `cookies.txt`
- `-File`
- `psag-script-`
- `.ps1`

## proxy_requests.yml — CookieMorpher Reported Deployment And Sync HTTP Requests

**c-uri-host:**
- `test.staticvpn.us`
- `ntp.nexusvpn.cloud`

**cs-uri-stem:**
- `/api/v1/deploy/`
- `/api/v2/sync/`
- `/api/vs/sync/`
- `/api/v2/sync`
- `/api/vs/sync`

## Sources

- https://www.threatlocker.com/blog/threatlocker-threat-intelligence-discovers-unknown-malware-cookiemorpher
