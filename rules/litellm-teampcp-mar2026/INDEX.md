# litellm-teampcp-mar2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — LiteLLM TeamPCP Supply Chain (Mar 2026) - Malicious C2/Exfil Domain DNS Query

**query:**
- `models.litellm.cloud`
- `checkmarx.zone`
- `.models.litellm.cloud`
- `.checkmarx.zone`

## file_event.yml — LiteLLM TeamPCP Supply Chain (Mar 2026) - Malicious File / Hash Match

**TargetFilename:**
- `litellm_init.pth`
- `.config/sysmon/sysmon.py`
- `.config/systemd/user/sysmon.service`
- `/tmp/pglog`
- `/tmp/.pg_state`
- `/tmp/tpcp.tar.gz`

**Hashes:**
- `71e35aef03099cd1f2d6446734273025a163597de93912df321ef118bf135238`
- `8395c3268d5c5dbae1c7c6d4bb3c318c752ba4608cfcd90eb97ffb94a910eac2`
- `d2a0d5f564628773b6af7b9c11f6b86531a875bd2d186d7081ab62748a800ebb`
- `a0d229be8efcb2f9135e2ad55ba275b76ddcfeb55fa4370e0a522a5bdee0120b`

## network_connection.yml — LiteLLM TeamPCP Supply Chain (Mar 2026) - C2 Network Connection

**DestinationIp:**
- `83.142.209.11`
- `45.148.10.212`
- `46.151.182.203`

## Sources

- https://docs.litellm.ai/blog/security-update-march-2026
- https://github.com/pypa/advisory-database/blob/main/vulns/litellm/PYSEC-2026-2.yaml
- https://github.com/advisories/GHSA-5mg7-485q-xm76
- https://hunt.io/blog/33k-exposed-litellm-teampcp-c2-supply-chain-attack
- https://www.endorlabs.com/learn/teampcp-isnt-done
