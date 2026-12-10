# cyberstrikeai-isp — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — CyberStrikeAI ISP Intrusion - Console Domain DNS Query

**query:**
- `internet-money.xyz`
- `.internet-money.xyz`

## file_event.yml — CyberStrikeAI ISP Intrusion - PHP Web Shell Hash

**Hashes:**
- `9C70B61A4C0DA2DD6D8C998A52C7B60C9D4005E2E36E658E94AF9F18FB4F13F1`

## network_connection.yml — CyberStrikeAI ISP Intrusion - C2/Relay IP Connection

**DestinationIp:**
- `2.26.80.51`
- `78.47.123.137`

## Sources

- https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/
