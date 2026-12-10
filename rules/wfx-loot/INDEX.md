# wfx-loot — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — wfx-loot CI Secret Stealer - Known Payload Hash and Injected File Paths

**Hashes:**
- `89695abb392d5cfd4972672961e644bb46baa98aa1ed7173c2a2816c762735cf`

**TargetFilename:**
- `.*\.github/workflows/build-audit-[a-z0-9]{6}\.yml$`
- `.*\.ci-[a-z0-9]{6}\.sh$`

## network_connection.yml — wfx-loot CI Secret Stealer - HTTP Exfiltration C2

**DestinationIp:**
- `194.150.166.244`
- `18.143.168.96`
- `153.75.82.159`

**DestinationPort:**
- `8080`

## proxy.yml — wfx-loot CI Secret Stealer - HTTP Exfiltration Path and Telegram Callback

**c-uri:**
- `/exfil`
- `://api.telegram.org/`
- `sendDocument`
- `-1004340163187`

**dst_ip:**
- `194.150.166.244`
- `18.143.168.96`
- `153.75.82.159`

## Sources

- https://www.ox.security/blog/thousands-of-github-accounts-hijacked-with-wfx-loot-ci-secret-stealing-malware-via-github-actions-npm/
- https://www.stepsecurity.io/blog/wfx-loot-campaign-update-30-november-2026
