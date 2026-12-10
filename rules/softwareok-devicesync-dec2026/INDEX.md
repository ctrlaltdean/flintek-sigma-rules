# softwareok-devicesync-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — SoftwareOK DeviceSync Staging Domain DNS Query

**QueryName:**
- `c1a2.top`
- `mail.c1a2.top`
- `.c1a2.top`

## file_event.yml — SoftwareOK DeviceSync Installation Or Scheduled Task File Creation

**TargetFilename:**
- `C:\ProgramData\Microsoft\DeviceSync\b2\`
- `C:\ProgramData\DeviceSync\b2\`
- `\System32\Tasks\UPnp\MicrosoftEdge_dcntel`

## file_event_hashes.yml — SoftwareOK Trojanized Installer SHA256 File Detection

**SHA256:**
- `434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8`
- `1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0`
- `551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d`
- `5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a`
- `393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83`

## network_connection.yml — SoftwareOK DeviceSync Corroborated Python RAT C2 Connection

**DestinationIp:**
- `8.210.69.51`
- `::ffff:8.210.69.51`

**DestinationPort:**
- `9876`

## process_creation.yml — SoftwareOK DeviceSync Python Agent Or Native Plugin Worker Execution

**Image:**
- `C:\ProgramData\Microsoft\DeviceSync\b2\`
- `C:\ProgramData\DeviceSync\b2\`
- `\python.exe`
- `\pythonw.exe`
- `\\KKKD\.PluginHost\.[^\\]+$`

**CommandLine:**
- `\py39\agent\py_client_dsv2.py`
- `\py_client_b2_dll.py`
- `--plugin-host`
- `--pipe`

## proxy_requests.yml — SoftwareOK DeviceSync Payload Download Requests

**c-uri:**
- `^/dl/(7zr\.exe|dsv2_py39_agent\.7z)(\?.*)?$`

## Sources

- https://asec.ahnlab.com/en/96827/
- https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
- https://www.csoonline.com/article/4256263/attackers-hijack-softwareok-downloads-to-spread-a-python-rat-and-a-native-backdoor.html
