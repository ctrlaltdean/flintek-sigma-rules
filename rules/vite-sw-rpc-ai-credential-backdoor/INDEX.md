# vite-sw-rpc-ai-credential-backdoor — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event_persistence.yml — Vite _sw_rpc Backdoor Host Persistence Artifacts (CVE-2026-140097)

**TargetFilename:**
- `/sudoers.d/99-`
- `/.ssh/authorized_keys`

## network_connection_relays.yml — Inbound Connection From Vite _sw_rpc Campaign Relay IP (CVE-2026-140097)

**SourceIp:**
- `185.190.140.93`
- `87.106.146.58`
- `164.90.230.62`
- `43.159.152.61`
- `92.205.30.80`
- `103.16.202.40`
- `43.161.194.89`
- `103.116.38.142`
- `118.22.31.248`
- `192.3.166.239`
- `64.64.234.128`
- `20.235.255.243`
- `1.245.60.124`
- `186.30.164.45`
- `43.231.249.169`
- `93.118.120.215`
- `148.113.239.61`
- `109.172.55.113`
- `143.246.217.97`
- `161.97.105.122`
- `78.24.133.170`
- `72.61.223.110`
- `161.35.33.4`
- `80.211.157.215`
- `23.145.36.10`
- `136.144.243.106`
- `198.50.202.85`
- `66.116.254.69`
- `107.173.71.84`
- `167.88.180.143`
- `154.9.25.72`
- `208.95.136.60`
- `85.209.9.246`
- `103.227.84.98`
- `178.160.216.2`
- `183.111.227.93`
- `192.145.220.52`
- `177.104.167.177`
- `20.219.111.203`
- `45.161.228.42`
- `88.247.195.85`
- `157.245.111.99`
- `82.148.229.128`
- `178.22.24.98`
- `72.61.65.101`
- `72.62.148.89`
- `154.197.69.105`
- `185.62.56.128`

## webserver_requests.yml — Vite Dev Server _sw_rpc Backdoor Request Pattern (CVE-2026-140097)

**cs-uri-stem:**
- `/_sw_rpc`
- `/@id/__vite-browser-external:`
- `/@id/__vite-optional-peer-dep:`
- `import.meta.glob`
- `globalThis._swPostHooked`
- `globalThis._swErrGuarded`

## Sources

- https://lupovis.io/blog/vite-sw-rpc-backdoor-claude-codex-antigravity
- https://thehackernews.com/2026/12/attackers-exploit-critical-vite-bug-to.html
