# UAC-0244 "Ukrainian Queens" / SilentLoop Campaign - IOC Index

Plain-text indicator reference for `rules/uac-0244-ukrainian-queens/`.
Full campaign writeup: see the vault note
`UAC-0244 SilentLoop - Ukrainian Queens Campaign (Dec 2026).md`.

## dns_queries.yml

Domains (exact match + subdomain `endswith`):

- `ukrainian-queens.com` - lure site (Windows dropper + Android APK WebView target), re-registered 2026-11-29
- `fdghertherthrthertherthert.shop` - SilentLoop primary WebSocket C2, registered 2026-12-01, resolves (behind Cloudflare)
- `akgdsakfnsdkfgnsdgnjanfjabgjsdnfkdsagjdanfsanf.top` - SilentLoop Telegram-only fallback C2; on registry serverHold as of 2026-12-13, does not currently resolve
- `mdm-server-update-telemetry-bbestlite.sbs` - CamelSpy (Android) exfil endpoint, `/data` and `/upload`

## network_connection.yml

- `46.8.229.17:8443` - socks_tunnel Python SOCKS5 implant TLS C2 (pinned CA `CN=socks-tunnel-ca`)
- `92.223.84.254` - lure page hosting IP (Gcore, AS199524) - shared hosting, lower confidence than the dedicated items above

## file_event.yml

SHA-256 hashes (7 confirmed-malicious; 3 additional hashes in the source
labeled "Add-Type artefact (not malware)" by the researcher are deliberately
excluded):

- `700a21467f0d8c6d9d0cb6f033f0d2b8767fe3a28c26542362700eced62e7082` - ZIP container of UkrainianQueens.exe
- `aed6e30e941acecc94d7612e35a31e4127880b477352f50656985c9fee6fdf73` - UkrainianQueens.exe (dropper)
- `1a744e80544c37ba1787005d8fb3123f70fd1834c9be82abf794949fbd90dcaf` - UkrainianQueens.dll (embedded)
- `962232bf1910817b20cbdc86266f889efd3b3294ede698285089774887e9baa5` - SilentLoop v1.0.9 (PowerShell)
- `53606df5d07aef53e9a8480ccc6899d3317f0bd3f5e1372c72565f59ba872f8b` - PYSHIELD launcher (PYC)
- `989c6e3831fb918843f4a7eedd3fbbe8e2433894f6bcb0a8749e1429ce8fd0fb` - socks_tunnel embedded PYC
- `d735e80ba9aa6528f7e8e7d6b38c40fcc4be2ca8c2917c45260078ab4e7e8aa8` - CamelSpy (Android APK)

## process_creation.yml

Behavioral pattern, not a discrete IOC list - detects the SilentLoop
persistence execution chain:

- Scheduled task `MicrosoftEdgeUpdateMachineUA` (mimics legitimate `MicrosoftEdgeUpdateTaskMachineUA`)
- Parent: `conhost.exe --headless`
- Child: `powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\ProgramData\ua\client.ps1"`
- Dropped file path: `C:\ProgramData\ua\client.ps1`

## Additional context IOCs (not encoded as Sigma rules)

- Telegram fallback channel URLs: `t.me/s/asfgjhgfdsasfgjhgfds`, `t.me/s/gsdusfviuhbhfnkdsjivfbh`, `t.me/s/afjhdsxcvbnjkhgfvbh`, `t.me/s/reserve_channel_4` (the 4th handle was registered by the researcher, not the attacker)
- Dropbox app key `51muvrtdf5wmfo5`, drop folder `/c2` (socks_tunnel secondary C2)
- Host artifacts: `C:\ProgramData\ua\client.ps1`, `client.log`, `client.log.1`, `ch.dat`; scheduled task `LauncherBootstrap`; registry `HKCU\Software\Microsoft\Windows Script\Settings\AmsiEnable = 0`
- **Not included as IOCs**: per-build AES keys/master secret/PSK/XOR key, and the TLS/APK signing certificate fingerprints given in the source - these regenerate on every build and are explicitly called out by the researcher as worthless for durable detection.

## Sources

- https://blog.synapticsystems.de/swipe-right-for-silentloop-inside-uac-0244s-ukrainian-queens-campaign
- https://cert.gov.ua/article/6288271
- https://news.resiliencesecurities.com/story/fake-ukrainian-dating-app-delivers-android-spyware-and-windows-backdoor-c0d8e58466
- http://malpedia.caad.fkie.fraunhofer.de/details/ps1.silentloop
- https://mallory.ai/malware/019e5204-70e4-763b-a732-c764e4be187e
