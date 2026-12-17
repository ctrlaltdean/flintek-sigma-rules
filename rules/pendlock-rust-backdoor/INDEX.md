# pendlock-rust-backdoor — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — Pendlock / OpsAgent / Orion Toolkit - Malicious C2 Domain DNS Query

**query:**
- `d26sgldutjtny4.cloudfront.net`
- `d35htktbyt7nxc.cloudfront.net`
- `d19v1tntmz2i98.cloudfront.net`
- `d39xdw70idetkz.cloudfront.net`
- `sec-journalists-customize-engines.trycloudflare.com`
- `.d26sgldutjtny4.cloudfront.net`
- `.d35htktbyt7nxc.cloudfront.net`
- `.d19v1tntmz2i98.cloudfront.net`
- `.d39xdw70idetkz.cloudfront.net`
- `.sec-journalists-customize-engines.trycloudflare.com`

## file_event.yml — Pendlock Rust Implant - Sideloaded Loader DLL and Known Loader Hashes

**TargetFilename:**
- `C:\Users\Public\kcinst32.dll`
- `C:\Users\Public\kcinst.exe`
- `C:\Users\Public\unknown.ico`

**Hashes:**
- `d9848d9e0615acc52626f144529a69147b341c9d662ba30775f820417f1fd825`
- `959c9e6338aa50748cec160f6c80c866dc440a009faf8c67bf2b868a24d5ef6c`

## network_connection.yml — Pendlock / OpsAgent / Orion Toolkit - C2 Network Connection

**DestinationIp:**
- `178.128.208.35`
- `13.250.45.121`
- `157.20.104.0/23`

## process_creation.yml — Pendlock / OpsAgent - GetSystem Temporary Service Batch Execution

**ParentImage:**
- `\services.exe`

**Image:**
- `\cmd.exe`

**CommandLine:**
- `C:\Users\Public\`
- `.bat`

## proxy_requests.yml — Pendlock Rust Implant - Fake Cloud SDK C2 Traffic

**cs-uri-stem:**
- `/api/v2/sdk/init`
- `/api/v2/sync/pull`
- `/api/v2/telemetry/batch`
- `/api/v2/stream`

## Sources

- https://www.bitdefender.com/en-us/blog/businessinsights/pendlock-rust-implant-malware-research
- https://github.com/bitdefender/malware-ioc/blob/master/2026_12-pendlock-iocs.csv
