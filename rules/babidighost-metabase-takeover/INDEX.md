# babidighost-metabase-takeover — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## network_connection.yml — BabidiGhost Metabase Takeover C2 Network Connections

**DestinationIp:**
- `110.42.146.198`
- `121.4.132.191`
- `51.83.77.108`
- `45.92.111.116`
- `45.92.110.53`
- `45.92.108.0/22`

**DestinationPort:**
- `18146`
- `8443`
- `8889`
- `8890`

## webserver.yml — Metabase Exposed Admin Panel Exploitation Attempt (BabidiGhost Pattern)

**cs-uri-stem:**
- `/api/setup`
- `/api/session`
- `/api/database`
- `/admin`

## Sources

- https://socradar.io/blog/babidighost-metabase-takeovers/
- https://socradar.io/blog/babidighost-ai-augmented-cybercrime/
- https://www.spectrum.security/threats/babidighost-metabase-mass-takeover
