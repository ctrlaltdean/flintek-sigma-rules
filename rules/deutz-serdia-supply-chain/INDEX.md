# DEUTZ SerDia Supply Chain Compromise — IOC Index

Plain-text indicator reference for `rules/deutz-serdia-supply-chain/`. See the vault
note for full narrative and caveats:
`/vault/Hermes/Reference/DEUTZ SerDia Software Update Supply Chain Compromise (Dec 2026).md`

## Domains / URLs (dns.yml, proxy.yml)

- Domain: `deutz-diagnose[.]de` — DEUTZ's own update-content domain, breached by
  attackers. ALSO serves legitimate SerDia update traffic — never block/alert on
  domain alone, only on domain + confirmed malicious path.
- Confirmed malicious collector/downloader paths (host `deutz-diagnose[.]de`):
  - `/zz9911b/c.php` — credential/file exfiltration collector (high confidence)
  - `/zz9911b/b.php` — host-identity/status reporting (high confidence)
  - `/zz9911b/g.php` — secondary payload download (medium-high confidence)
  - `/zz9911b/p.ps1` — PowerShell payload download, early variant (medium confidence)
- Lower-confidence / single-source, not used for a high-severity rule:
  - `/zz9977b/c.php` — seen only in passive DNS; Microsoft could not confirm directly
- Update-channel path used circumstantially (not confirmed tampered):
  - `deutz-diagnose[.]de/Update-Server/Deutz/scripts/GetContentListWildcard.php`

## IPv4 — explicitly EXCLUDED

- `85.209.49[.]57` — hosting IP for deutz-diagnose[.]de. Multiple sources label it
  "hosting context only, not a standalone malicious indicator" because it also serves
  legitimate DEUTZ update content. **No Sigma rule in this folder uses this IP.**
  See vault note Caveats for full reasoning.

## File / directory artifacts (file_event.yml, process_creation.yml)

- `C:\ProgramData\zz9911probe\` — malware staging directory (no legitimate use)
- `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\zz9911.exe`,
  `zz9911.lnk`, `zz9911*.vbs` — Startup persistence
- `C:\Windows\SysWOW64\GroupPolicy\Machine\Scripts\Startup\zz9911gpo.vbs` — GPO
  startup persistence
- `C:\Program Files (x86)\Sontheim\DeutzUpdateTool\DeutzUpdateTool.exe` — legitimate,
  abused updater (delivery vector, not itself malicious)

## SHA-256 hashes (file_event.yml)

| Hash | File |
|---|---|
| b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb | zzd32.dll |
| 0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470 | zzd64.dll |
| 65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715 | zz9911.exe |
| 228a45ba3d3deab12a808e55b7d2d0d09963e822c7ff8babcfc01c8b15dd9f47 | zz9911.lnk |
| 9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38 | zz9911.ps1 |
| 32bc2918b72ffed2c0f9e21680fbeecac3e309185d0a3e7aeed8b0020e7483b3 | zz9911.ps1 (earlier variant) |
| 07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505 | zz9911_beacon.vbs |
| 1710288e724fb86719aad4cb9ff17c844151e20bc5acc3c73ad24aa42e530478 | zz9911_beacon.vbs (earlier variant) |
| 83523ecf05d88e5c61ddd9851e70a0a01c81dfd7f4094adc6dbfa53d7ccdb436 | zz9911_beacon.vbs (downloader variant, requests /zz9911b/g.php) |
| b722a866140a2886bf7b4d6e4568d23d73c734146d2501fa38821b587bf5becd | zz9911v8.vbs |
| 030e9c477dfd2f834e856023af6bd1d7f8485202d1d28fa17ca3ddc3151a9d51 | zz9911v9.vbs |
| ada106ec13d0225673257fee6691bf2a0250c154453ea42a31d823bdde07b42b | zz9911v9.vbs (earlier variant) |
| 2ef8fead7ea21cd22005c4f952f633c6cc54eac2c972420c8cf89190fc675606 | zz9911v10.vbs |
| 9809cdc14163c2de4ed9135aa7846d4a8dcd163ffc8a7289c5e438176069722b | zz9911v12.vbs |
| 7759df9d7d413610bbc214962fa700ebd6dc614b77920d5582da0890488de905 | zz9911v13.vbs |
| c0ce01e3a25603c92bfff3f4f55cd9900a44c8041e3e6679f90709624698d389 | zz9911v14.vbs |
| 682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea | zz9911gpo.vbs (GPO variant 1) |
| 847945ee0357ba428a66f3f6d39caa42ae1d326a657998335fd4488de341febf | zz9911gpo.vbs (GPO variant 2) |
| fe7ec093fbfe3d4e5524e90a65d5cb3fe1b0ea0b74a4b3366a116275ad33eedf | unattributed zz9911 component (Gurucul IOC table) |
| 881dfd4e1504982d55dafff440b1ca139a8a8b704b9bd3eef1bea09660aa2a88 | zz9911_cfgprobe.txt (probe marker, no exec content) |
| e740dc93a49c28a83fe722648a4d88e41a2258ef951082c0b31ad087a82a815e | zz9911_probe2.txt (probe marker, no exec content) |

## Process behavior (process_creation.yml)

- `powershell.exe` with `-ExecutionPolicy Bypass` or `-WindowStyle Hidden`,
  command line containing `zz9911.ps1`
- `rundll32.exe` with command line containing both `\ProgramData\zz9911probe\` and
  either `zzd32.dll` or `zzd64.dll`

## Sources

- https://microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds
- https://fieldeffect.com/blog/credential-stealing-vbs-malware-deutz
- https://blackpointcyber.com/blog/zzstealer-abusing-the-software-supply-chain-for-credential-theft
- https://securityaffairs.com/205569/ai/ai-assisted-supply-chain-attack-hits-hundreds-of-organizations-through-deutz-software.html
- https://meterpreter.org/deutz-serdia-supply-chain-attack/
- https://searchandshield.com/news/deutz-serdia-supply-chain-attack
