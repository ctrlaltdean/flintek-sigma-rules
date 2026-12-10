# obfuscator-tools-backdoor — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — DNS Query for obfuscator.tools Backdoor C2 Domain

**query:**
- `siyahi.top`
- `.siyahi.top`

## file_event.yml — obfuscator.tools Backdoor Webshell File Creation (mrz.php)

**TargetFilename:**
- `/mrz.php`
- `\mrz.php`

## webserver.yml — obfuscator.tools Backdoor Remote File-Fetch Webshell Drop Trigger

**cs-uri-query:**
- `\?mrz=`
- `&mrz=`
- `\?file=`
- `&file=`

## Sources

- https://isc.sans.edu/diary/33556
- https://intel.threadlinqs.com/threat/TL-2026-7048
