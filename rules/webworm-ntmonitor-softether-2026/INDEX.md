# webworm-ntmonitor-softether-2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_hash_and_config.yml — Webworm NtMonitor SoftEther Bridge - Known Hashes and Config Artifact

**Hashes:**
- `90e70c0b04ecb9dfa1d5c60fe7de901846ebf0b54754ea12dde1ccb77623a6e8`
- `4532584e9c35e03bcaa97d475eefc373d0aa9baf6a628776b4acef23cd10f222`
- `b12d5e345b013d363d13340f9423503d89180e0fd5d9f48fc50bd89d2276e6f7`

**TargetFilename:**
- `\setting.conf`
- `\@setting.conf`

## network_connection_c2.yml — Webworm NtMonitor SoftEther Bridge - Known C2/Cascade Destination

**DestinationIp:**
- `216.238.108.22`

## process_creation.yml — Webworm NtMonitor SoftEther Bridge - PE Metadata Artifacts

**OriginalFileName:**
- `netcapa.exe`

## proxy_http_paths.yml — Webworm NtMonitor SoftEther Bridge - Renamed HTTP Handshake Paths

**c-uri:**
- `/update/alive.cgi`
- `/update/picture.cgi`

## Sources

- https://www.rapid7.com/blog/post/tr-spying-on-governments-no-malware-custom-webworms-toolkit-softether-bridge
- https://thehackernews.com/2026/11/webworm-suspected-of-modifying.html
- https://www.defenderdaily.com/stories/2026/11/webworm-rebuilt-softether-vpn-bridge
- https://www.spectrum.security/threats/webworm-softether-bridge
