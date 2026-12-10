# sckit-screenconnect-worm — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — SCKit ScreenConnect Worm - DNS Queries to Attacker Relay Domains

**query:**
- `ns.mo7sen.dev`
- `sc.payproofkit.com`
- `cdn007-digitaldownloads.com`
- `newnewnew.gotdns.org`
- `soxnewwork.homedns.org`
- `.mo7sen.dev`
- `.payproofkit.com`
- `.cdn007-digitaldownloads.com`

## file_event.yml — SCKit ScreenConnect Worm - Dropped Toolkit Files

**TargetFilename:**
- `\sc.msi`
- `\sckit-run.bat`
- `\sckit-decoder.ps1`
- `\TrapWatch.ps1`
- `\Panel-Lateral.ps1`
- `\Run-Lateral-Full.bat`
- `\runnew.cmd`
- `\ToolboxRelayUploader.exe`
- `\ProgramData\RelayTrap\`

## network_connection.yml — SCKit ScreenConnect Worm - C2 Network Connections

**DestinationIp:**
- `185.99.255.28`
- `155.94.150.39`

## scheduled_task.yml — SCKit ScreenConnect Worm - TrapWatch Scheduled Task Creation

**CommandLine:**
- `TrapWatch`

**Image:**
- `\schtasks.exe`

## Sources

- https://huntress.com/blog/sckit-worm-rogue-screenconnect
- https://thehackernews.com/2026/11/screenconnect-attacks-target-at-least.html
- https://cyberpress.org/sckit-worm-connectwise-screenconnect
