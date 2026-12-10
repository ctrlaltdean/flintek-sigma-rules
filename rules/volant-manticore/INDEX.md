# volant-manticore — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — Volant Manticore KuboShell and Homa Framework Dropped Files

**TargetFilename:**
- `\MilitaryHeritageProposal.doc`
- `\AI_Healthcare_Seminar.zip`
- `\Ai_Healthcare_Seminar_Online.zip`
- `\Install-Remotely.ps1`
- `C:\Users\Public.log`
- `C:\Users\Publicre.txt`

## network_connection.yml — Volant Manticore KuboShell Homa Stager Hardcoded C2 IP

**DestinationIp:**
- `185.205.187.109`

**DestinationPort:**
- `8000`

## proxy.yml — Volant Manticore N-able RMM Downloader via medochomie Domain

**c-uri-host:**
- `remote.medochomie.com`
- `.medochomie.com`

**c-uri:**
- `/api/ClientDownloads/WindowsInstaller/`

## Sources

- https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/
- https://thehackernews.com/2026/11/iran-aligned-volant-manticore-uses-ipfs.html
