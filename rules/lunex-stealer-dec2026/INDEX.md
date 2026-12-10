# lunex-stealer-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## debug_log_artifact.yml — Lunex Stealer Debug Log File Artifact (Dec 2026 JScript Chain)

**TargetFilename:**
- `\lunex\logs.txt`

## dns_queries.yml — Lunex Stealer C2 Domain DNS Query (Dec 2026 JScript Chain)

**query:**
- `rlxms.com`
- `.rlxms.com`

## file_event_hashes.yml — Lunex Stealer Known File Hashes (Dec 2026 JScript Chain)

**Hashes:**
- `15C2DE1E3CDAA835B0FE9165355E6AB6A0C4F99386A025E1ED19EC2BD7BF6527`
- `3475002A98D7C0DC73BFBFBD4C3F9DFEBC8F7FA3911DDB3BEAD145B88269FF0F`
- `D7AF89DB9032772C7638D2154705191731E6E1ECF575C6F02E099105924F275B`
- `A030484491BA378C1BCADDB1105E14F58FEA0CDB3A857CEA8760814D736D8F49`
- `80CFD41A9372830FDA61CEE57733A9A0234FA0DE5C77817038074FC0B536E03E`
- `B469E519AE1091242AAEB9786190FD1B749852E1B1A2E22379D0FECCD081D016`
- `2B0C003D82630704AB911D0677E10807986F77B9EE3A8E87839F28C42459D022`
- `A3D659202BF164F4888DC98DD6331F7BA243079DDC86733A40C15335FBF528B7`

## network_connection.yml — Lunex Stealer C2 IP Network Connection (Dec 2026 JScript Chain)

**DestinationIp:**
- `194.165.16.55`

## Sources

- https://www.threatdown.com/blog/lunex-stealer/
- https://thehackernews.com/2026/12/lunex-stealer-targets-european.html
- https://intel.threadlinqs.com/threat/TL-2026-7413
