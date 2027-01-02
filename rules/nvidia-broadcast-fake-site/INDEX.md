# nvidia-broadcast-fake-site — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## installer_hashes.yml — Fake NVIDIA Broadcast Site Campaign - Malicious Archive and Installer Hashes

**Hashes:**
- `aa48bbdf71e194322d220bc6631964c2278a9c345785d9687a2ae59bdbe31642`
- `134c5c2a557ca9a59377b9a64fe2e74a41d9a60ae6168c75a92c64a2e5b5d6e9`

**TargetFilename:**
- `nvidia_broadcast_4.05.12.zip`
- `versio_standart_4.12.04.exe`

## malicious_dns_queries.yml — Fake NVIDIA Broadcast Site Campaign - Malicious DNS Queries

**query:**
- `www.nvidbroadcast.com`
- `furni-works.cc`
- `hostanalytics.cc`
- `.nvidbroadcast.com`
- `.furni-works.cc`
- `.hostanalytics.cc`

## network_connection.yml — Fake NVIDIA Broadcast Site Campaign - Non-Standard Port C2 Connection

**DestinationIp:**
- `31.7.63.250`

**DestinationPort:**
- `3333`
- `3334`

## Sources

- https://isc.sans.edu/diary/33666
- https://blog.gridinsoft.com/fake-nvidia-broadcast-installer/
- https://dfirwire.com/articles/fake-nvidia-broadcast-site-pushes-100-mb-malware-archive-with-dual-c2-channels
