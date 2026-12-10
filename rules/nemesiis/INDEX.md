# NemesIIS (CVE-2026-142748) — IOC Index

Plain-text reference for everything encoded in `rules/nemesiis/*.yml`. Status
as of 2026-12-10, actively evolving — see the 2am recheck job for updates.
Sources are cited per section; cross-confirmed items are noted.

## Network — C2 / stager / dropper infrastructure (high confidence)
`network_connection.yml` — cross-confirmed across Rapid7, Field Effect, Bitdefender

| IP | Role | Source |
|---|---|---|
| 38.33.137.165 | Cobalt Strike stager/C2 (multiple ports: 30858, 21053, 30853, 30838, 3083, 3085) | Rapid7, Bitdefender |
| 38.33.137.163 | Stager (ports 3083, 8083) | Bitdefender |
| 38.33.137.145 | Stager (ports 30858, 30585) | Bitdefender |
| 38.33.129.162 | Stager/beacon on SQL Server targets (ports 14571, 49052), seen since 2026-11-30 | Bitdefender |
| 38.33.135.99 | Stager/beacon on SQL Server targets (ports 17296, 31638) | Bitdefender |
| 149.104.111.71 | PowerShell stager host | Field Effect, Bitdefender |
| 212.83.162.37 | Dropper payload host (serves `nvm.exe` disguised as `band.png`) | Bitdefender |
| 177.72.161.228:443 | Hands-on follow-on activity after initial scan | Bitdefender |
| 129.226.91.205:8081 | PowerShell reverse shell observed on a domain controller | Huntress |
| 38.102.85.181 | Host associated with Invoke-ConPtyShell activity | Huntress |
| 45.39.198.18 | Source host for `install.ps1` loader | Huntress |

URLs seen: `hxxp://38.33.137.165:30858/Wmdrb`, `hxxp://149.104.111.71/x`,
`hxxp://212.83.162.37/band.png`, Cobalt Strike beacon paths under
`/Swagger/*/cloud/*` (polling GET uses a Firefox 3.6 user agent).

## Network — C2 domains
`dns.yml` — Huntress

| Domain | Role |
|---|---|
| c05.45-39-198-18.sslip.io | C2 hostname for the `install.ps1` loader |
| kaquanhao.oss-cn-hongkong.aliyuncs.com | Alibaba OSS object-storage host used to deploy NukeRAT |

## Network — reconnaissance/exploitation source IPs (lower confidence, fast churn)
`network_connection_recon.yml` — Blackpoint Cyber APG; treat as scan evidence, not confirmed compromise

23.95.230.28, 23.154.136.177, 23.157.88.31, 38.91.106.5, 38.99.82.151,
38.107.226.234, 38.114.123.5, 38.143.66.60, 67.220.72.79, 67.220.73.34,
67.220.85.202, 203.55.81.2, 192.236.152.52, 47.103.211.180, 69.48.229.121,
69.8.136.156, 92.118.204.235, 146.0.236.50, 43.167.217.64, 146.70.14.25

GreyNoise reports 200+ distinct source IPs within the first 24h — this list
is a snapshot, not exhaustive, and will be stale within days.

## File hashes
`filehash.yml` — Bitdefender, confirmed real-world ransomware deployment

| File | MD5 | SHA-256 | Notes |
|---|---|---|---|
| Mallox ransomware (as `C:\Windows\System32\svchost.<random>.exe`) | c130b2232e6b2370bb7cc4ebbb370421 | 0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7 | 698880 bytes, runs as SYSTEM, sample not fully analyzed by Bitdefender |
| Dropper `nvm.exe` (as `C:\Users\Public\nvm.exe`) | 1b6e36c446e222d12021ba6574096049 | 56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666 | 5475328 bytes, downloaded from 212.83.162.37/band.png |

No hash recovered for the Cobalt Strike beacon DLL (internal name `Travel.dll`,
loaded in memory by shellcode only).

## Webserver (IIS log) request-path markers
`webserver.yml` — Huntress, durable across hosts since they're fixed payload parts, not attacker IPs

- `/:",1)` — colon + Unicode right double quote (U+201D) + `,1)`, start of every observed exploit request
- `Shared+Sub+New ... HttpContext.Current.Response` (IIS logs spaces as `+`)
- `Sub+R(__ctrl) #Const+P=1 #EndIf` — wrapper tail of the exploit payload
- 7-8 repeated `/.../` segments leading to `Windows/WinSxS/...aspnet_webadmin_b03f5f7f11d50a3a.../default.aspx`

Other markers seen (Blackpoint, not yet in a rule): `X-Marker` response header
used for blind verification, `WScript.Shell`/`StdOut.ReadAll` in injected code,
URL-encoded Unicode `%E2%80%A8` (line separator) / `%E2%80%9C` / `%E2%80%9D`
(curly quotes).

## Process-creation (host) patterns
`process_creation.yml` — Huntress, Rapid7, Field Effect

- Parent process `w3wp.exe` is the common thread across every pattern below
- `whoami`/`hostname.exe` spawned directly by `w3wp.exe`
- Command-line markers: `NEMESIIS-RCE`, `NEMESIIStzfn` (machineKey harvesting), `NEMESIIShosak00`-`NEMESIIShosak03` (Blackpoint)
- Arithmetic verification: `whoami&echo RCE:&set /a <8-digit number>-1`
- Variant B (Field Effect): `echo HG<8 hex chars> && whoami`
- Cobalt Strike staging: `new-object net.webclient` + `downloadstring` in the same command line
- Encoded PowerShell: `powershell` + `-EncodedCommand` together, or `powershell -NoP -NonI -Exec Bypass -EncodedCommand`
- `iex(irm('http:{0}{0}...'-f[char]47))` — Field Effect Variant D
- Output redirected to `C:\Windows\TEMP\o_[a-z0-9]{6}.txt`, later read back via web request
- `C:\Windows\Temp\KB<digits>.tmp` — temp file after whoami execution
- `C:\Windows\Temp\svchost.exe --bypass` — Rust-based local Stratum relay (cryptomining)
- `C:\Windows\Temp\gp.exe` — destination filename for `GodPotato-NET4.exe` (privilege escalation), retrieved via `certutil.exe`
- `nm-helper.exe` — XMRig-associated miner binary (Huntress)
- `install.ps1` — PowerShell loader, served from `45.39.198.18` / `c05.45-39-198-18.sslip.io`, deploys `NukeRAT` via `kaquanhao.oss-cn-hongkong.aliyuncs.com`
- Credential/secret search: `findstr /si /i /m "connectionString AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY machineKey EncryptionKey DecryptionKey DATABASE_URL" C:\inetpub\wwwroot\*`
- `zz_probe.txt` written/deleted under `C:\inetpub\wwwroot` — writable-directory probe (Field Effect)

## TDGate malware cluster (Blackpoint, not yet in a Sigma rule — flag for future addition)
- Windows binary: `nw.exe`, SHA-256 `f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41`
- C2: `888317.xyz`, bootstrap via `td-pool-01.f1push-eino.workers.dev`
- Markers: `.dsync_rs.cache`, `__TD_DRIVES__`, `@@TDHOST@@`/`@@TDBOOT@@`, protocol id `td-enc-v1`, hostnames `td-gate.local`/`td-tun.local`

## Possible attribution
GreyNoise ties some exploitation traffic to the **"ARTEX AI offensive
framework"** — unconfirmed, see `rules/artex-agentic-ai/` for the related
cluster. No other threat-actor attribution established as of publish.

## Caveats
- All attacker IPs are expected to rotate; the network rules will go stale
  fastest. IP/port infrastructure under 38.33.137.0/24 confirmed rotating by
  Bitdefender itself.
- Only Mallox + the nvm.exe dropper have confirmed-malicious hashes; the
  Cobalt Strike DLL and TDGate are named/described but not all hash-verified
  here.
- `network_connection_recon.yml` is intentionally kept at `level: medium`,
  not critical — it's inbound scan-source evidence, not confirmed compromise.
