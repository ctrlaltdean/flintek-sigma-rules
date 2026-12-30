# halo2shell — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — Halo2Shell HaloPSA Exploitation - Staged Payload Files Under SentItems

**TargetFilename:**
- `\Attachments\SentItems\`
- `\web.config`
- `[\\/](r|h|w|t|p)-[0-9a-fA-F]{4,}\.(ps1|exe|js|rxt)$`

## network_connection_c2_callback.yml — Halo2Shell HaloPSA Exploitation - Outbound Reverse Shell Callback (TCP 4444)

**Image:**
- `\w3wp.exe`
- `\wkhtmltoimage.exe`
- `\cmd.exe`
- `\powershell.exe`

**DestinationPort:**
- `4444`

## network_connection_confirmed_ips.yml — Halo2Shell HaloPSA Exploitation - Confirmed Exploitation Source IPs

**SourceIp:**
- `213.218.161.200`
- `69.8.133.250`
- `103.77.192.145`

## network_connection_lower_confidence_ips.yml — Halo2Shell HaloPSA Exploitation - Lower-Confidence Source IP

**SourceIp:**
- `95.139.171.96`

## process_creation.yml — Halo2Shell HaloPSA Exploitation - w3wp.exe/wkhtmltoimage.exe Spawning Shell

**ParentImage:**
- `\w3wp.exe`
- `\wkhtmltoimage.exe`

**Image:**
- `\cmd.exe`
- `\powershell.exe`

## proxy_requests.yml — Halo2Shell HaloPSA Exploitation - Anomalous HTTP Requests

**cs-uri-stem:**
- `/Attachments/SentItems/`
- `/api/Tickets`
- `/api/EmailTemplate/preview`
- `/api/EmailStore`
- `/api/kbarticle/vote`

**cs-uri-query:**
- `bulkresponse=true`
- `sqllookup`
- `extra_actions`

## Sources

- https://thehackernews.com/2026/12/halo-confirms-hackers-are-exploiting.html
- https://www.usehalo.com/checking-for-a-halo2shell-exploit
- https://precursorsecurity.com/blog/halo2shell-critical-halopsa-rce-vulnerability
- https://strongthium.com/notes/halo2shell-takes-hosted-halopsa-offline-self-hosted-servers
- https://www.huntress.com/blog/halo2shell-halopsa
- https://www.securityweek.com/halopsa-zero-day-halo2shell-exploited-one-day-after-disclosure
- https://fieldeffect.com/blog/halo2shell-could-compromise-windows-servers
