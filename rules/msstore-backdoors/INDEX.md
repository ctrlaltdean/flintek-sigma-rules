# msstore-backdoors — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — Trojanized Microsoft Store Apps - Malicious Domain DNS Query

**query:**
- `yg2gh9erfyh5f4g.top`
- `fruwertrwasq23.top`
- `ascalora.ai`
- `api.ascalora.ai`
- `cdn1.ascalora.ai`
- `cdn2.ascalora.ai`
- `cdn-mirror.ascalora.ai`
- `dir.sonikjp.org`
- `load.kokas4d.org`
- `pub.futsalbandung.org`
- `lodercheck.xyz`
- `lodertech.xyz`
- `lodereservehost.xyz`
- `.yg2gh9erfyh5f4g.top`
- `.fruwertrwasq23.top`
- `.ascalora.ai`
- `.dir.sonikjp.org`
- `.load.kokas4d.org`
- `.pub.futsalbandung.org`
- `.lodercheck.xyz`
- `.lodertech.xyz`
- `.lodereservehost.xyz`

## file_event.yml — Trojanized Microsoft Store Apps - Known Payload/Stager Hash Match

**Hashes:**
- `4ba18b299a6168cda2b9a216b733d52ad0f4b8661e9a745a12827bc6f0591e1d`
- `b982a89e9d6e6c72e9d991b87def4822b9e4c2605f1d2715058e85e15d643226`
- `30817f6a204df51da52c3830309eba8a39aa879ac44742db0dfbe07d3185bf2d`
- `b2040efbb0291451314ba4821eb412f7f2a061a88a99c830afe1621ea7d19904`
- `e27d133c3b29c1a0c0eca19b56dbb1db2f731db5c7b6dd3e7acacfdf49615cd3`
- `65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25`
- `ab0bf52dd02d0264acd22f7ce916c1d90f7490f09a81bbe81684ca1fe4e40860`
- `0d4312e2184f5f27ac53e55d2b8a25caa0aa3a59c3a910cff25d764a1c135f2f`
- `e802167f923c0a8e8359ee64e1fc14b50c2d4876e04878ac0004dc47097ce52b`
- `1ca8c72f48e368693852ce983dec7f4a2f978790c9a5e4eaa6584f7d4523bd8c`
- `4d581c832b75253cc680d7bec7224df32a5b11f63b8c0e60582da3d80353d038`
- `174a47de7119037a3bc1b7477e33dfdf650fa646b440e529370604ad13bf4727`
- `b7dd7a743f200722a05f695ca184fe62cea437b83f86ba44cba610bf32322795`

## process_creation.yml — Trojanized Microsoft Store Apps - Defender Exclusion Abuse and Disguised Stage-2 Process Names

**Image:**
- `\powershell.exe`
- `\Boost Note.exe`
- `\GitHubDesktop.exe`
- `\Fileside.exe`

**CommandLine:**
- `Add-MpPreference`
- `-ExclusionPath`
- `C:\`

**ParentImage:**
- `\powershell.exe`

## proxy.yml — Trojanized Microsoft Store Apps - C2 HTTP Request Pattern

**cs-uri-stem:**
- `/ghx/`
- `/g.php`
- `/boost.zip`
- `GoGit.ps1`
- `gasdk.ps1`

## Sources

- https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-11-29-Trojanized-applications-in-app-store.txt
- https://www.bleepingcomputer.com/news/security/fake-2fa-and-ai-apps-on-microsoft-store-hide-backdoors/
