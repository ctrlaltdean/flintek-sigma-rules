# artex-agentic-ai — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — ARTEX Agentic AI Campaign - Malicious Domain DNS Query

**query:**
- `xcai.pro`
- `nginxmysql.com`
- `.xcai.pro`
- `.nginxmysql.com`

## network_connection.yml — ARTEX Agentic AI Campaign - C2/Server Network Connection

**DestinationIp:**
- `85.11.167.52`
- `199.19.95.66`
- `199.19.95.67`
- `199.19.95.68`
- `91.92.240.238`
- `85.11.168.45`
- `178.16.54.129`
- `31.77.229.35`
- `38.244.50.120`
- `101.53.80.20`
- `205.214.59.31`
- `124.155.252.63`
- `154.201.79.246`
- `23.248.249.90`
- `23.158.220.98`
- `103.248.148.84`
- `203.160.133.172`
- `209.209.85.38`
- `45.153.126.223`
- `43.98.196.73`
- `213.111.150.145`

## process_creation.yml — ARTEX Agentic AI Framework - Web Server Spawning Shell (Web Shell Behavior)

**ParentImage:**
- `\w3wp.exe`
- `\php-cgi.exe`
- `\httpd.exe`
- `\apache.exe`
- `\tomcat.exe`
- `\java.exe`

**Image:**
- `\cmd.exe`
- `\powershell.exe`
- `\pwsh.exe`
- `\sh.exe`
- `\bash.exe`

## Sources

- https://www.ic3.gov/CSA/2026/261113.pdf
- https://www.darktrace.com/blog/agentic-attacks-in-the-wild-inside-three-artex-investigations
- https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- https://elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex
