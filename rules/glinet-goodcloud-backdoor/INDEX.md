# glinet-goodcloud-backdoor — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — GL.iNet GoodCloud Backdoor - Lookalike Domain DNS Query

**query:**
- `gl-inet.top`
- `.gl-inet.top`

## file_event.yml — GL.iNet GoodCloud Backdoor - Malicious File Artifacts

**TargetFilename:**
- `/ni.sh`
- `/gl-helper`
- `/gb`
- `/etc/init.d/urandom_seed`
- `/usr/bin/netstat`
- `/bin/netstat`
- `etc/glinet/.cache/gl-helper`
- `etc/glinet/.cache/gb`
- `etc/config/.gl/gl-helper`
- `etc/config/.gl/gb`
- `/tmp/f`

## network_connection.yml — GL.iNet GoodCloud Backdoor - C2/Reverse Shell Network Connection

**DestinationIp:**
- `170.39.226.219`
- `66.245.219.252`
- `65.20.71.131`
- `170.39.226.0/24`

## process_creation.yml — GL.iNet GoodCloud Backdoor - Masquerading Process Names

**CommandLine:**
- `crond -i /tmp/.log`

**Image:**
- `/ulogd`
- `/monitord`
- `/ujaild`

## proxy.yml — GL.iNet GoodCloud Backdoor - Dropper Stage HTTP Request

**c-uri-host:**
- `66.245.219.252`

**c-uri-port:**
- `8000`

**c-uri-query:**
- `/ni.sh`
- `/n5`

## Sources

- https://www.gl-inet.com/blogs/blog/glinet-security-notice-2026-11-20
- https://github.com/RemoteToHome-io/gl-security-incident-2026
- https://forum.gl-inet.com/t/2026-11-20-gl-inet-security-notice-goodcloud-kvm-routers/73056/79
- https://www.bleepingcomputer.com/news/security/hackers-exploit-glinet-cloud-flaw-to-infect-routers-kvm-devices/
- https://ciomonitor.com/articles/hackers-breached-gl-inet-s-cloud-to-plant-router-and-kvm-malware
- https://www.privacyaffairs.com/glinet-router-backdoor/
- https://github.com/admonstrator/glinet-csa-2026-01
