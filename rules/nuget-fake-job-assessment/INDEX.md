# nuget-fake-job-assessment — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — NuGet Fake Job Assessment Campaign - ClickFix C2 Domain Resolution

**query:**
- `cloudservicebase.ddns.net`
- `.cloudservicebase.ddns.net`

## file_event.yml — NuGet Fake Job Assessment Campaign - osk.exe Side-Load Staging Files

**TargetFilename:**
- `\osk\OskSupport.dll`
- `\osk\`
- `osk.exe`
- `\Launcher.exe`
- `\AppData\Local\Temp\`
- `C:\Windows\System32\`
- `C:\WINDOWS\System32\`

## process_creation.yml — NuGet Fake Job Assessment Campaign - Hidden osk.exe or MSBuild Stager Execution

**ParentImage:**
- `\MSBuild.exe`
- `\devenv.exe`
- `\explorer.exe`
- `\utilman.exe`
- `\winlogon.exe`

**Image:**
- `\dotnet.exe`
- `\osk.exe`
- `C:\Windows\System32\`
- `C:\WINDOWS\System32\`

**CommandLine:**
- `MSBuildAnalyzer.dll`
- `Hidden`

## proxy.yml — NuGet Fake Job Assessment Campaign - ClickFix Payload Fetch over HTTP

**c-uri-host:**
- `cloudservicebase.ddns.net`
- `.cloudservicebase.ddns.net`

**c-uri:**
- `/update/CVE-2026-44747_patch.dat`
- `figma-share.github.io`
- `//figma-share.github.io/`
- `.figma-share.github.io/`

## Sources

- https://socket.dev/blog/malicious-nuget-packages-fake-job-assessments
- https://cyfar.ca/posts/13-malicious-nuget-packages-target-net-developers-with-fake-job-assessments
- https://www.darkreading.com/threat-intelligence/attackers-net-developers-poisoned-job-assessments
- https://www.pk-sharma.com/briefing/socket-13-malicious-nuget-packages-fake-job-assessments
- https://blog.gridinsoft.com/malicious-nuget-packages/
- https://cyber.hendryadrian.com/article/20124/malicious-nuget-packages-use-fake-job-assessments-to-target-net-developers
