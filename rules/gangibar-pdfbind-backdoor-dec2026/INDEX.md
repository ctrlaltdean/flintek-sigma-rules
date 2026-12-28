# gangibar-pdfbind-backdoor-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — DNS Query to Gangibar PDFBIND1 Backdoor C2 Domain

**QueryName:**
- `gangibar.online`
- `.gangibar.online`

## file_event.yml — Gangibar PDFBIND1 Backdoor Dropped Files

**TargetFilename:**
- `\AppData\Local\Temp\svhostupd.exe`
- `(?i)\\AppData\\Roaming\\Svc[0-9a-f]{8}\\Svc[0-9a-f]{8}\.exe$`
- `(?i)\\AppData\\Local\\Temp\\cm_Svc[0-9a-f]{8}\.inf$`

## network_connection.yml — Network Connection to Gangibar PDFBIND1 Backdoor C2 IP

**DestinationIp:**
- `167.17.33.55`

**DestinationPort:**
- `443`

## process_creation.yml — Gangibar PDFBIND1 Backdoor UAC Bypass via CMSTP

**Image:**
- `\cmstp.exe`

**CommandLine:**
- `(?i)(^|\s)/au(\s|$)`
- `(?i)cm_Svc[0-9a-f]{8}\.inf(["\s]|$)`

## Sources

- https://viriback.com/a-c2-panel-and-a-windows-backdoor-hidden-in-fake-pdf-invoices/
- https://malware.news/t/a-c2-panel-and-a-windows-backdoor-hidden-in-fake-pdf-invoices/128738
