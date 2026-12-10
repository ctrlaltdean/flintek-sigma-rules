# emperador-systemkiller-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## driver_load.yml — Emperador Ransomware - SystemKiller BYOVD Driver Load

**ImageLoaded:**
- `\KSLDriver.sys`

## systemkiller_execution.yml — Emperador Ransomware - SystemKiller Kill-Service Execution

**CommandLine:**
- `--kill-svc`

**Image:**
- `\SystemKiller.exe`

## Sources

- https://security.com/threat-intelligence/emperador-ransomware-pivots-to-affiliate
- https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/
- https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/
