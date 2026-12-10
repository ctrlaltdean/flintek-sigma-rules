# protopterus-azerbaijan-spyware — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — Protopterus Azerbaijani Civil Society Spyware - C2 DNS Resolution

**query:**
- `m.needtowatchthelist.com`
- `needtowatchthelist.com`
- `pcstroretimmyfor4.com`
- `124739479852983750720935092.org`
- `.needtowatchthelist.com`
- `.pcstroretimmyfor4.com`
- `.124739479852983750720935092.org`

## file_event.yml — Protopterus Spyware - Known File Hash and Staging Path

**Hashes:**
- `3E99878C5B0DB1C031A5BAFE97986C274E34F207701DA934D1A6889D6DE6C3CA`
- `863281E75BEA6B4651193A796F49D959CEA1AB3AC9FE9316AFC2045AA74572A6`
- `6A4EC5ACDB548BBB2F934EE10E5A071F4FC93FC7BAA6741F81B36EF5D014C238`

**TargetFilename:**
- `\edge_diagnostics`

## proxy.yml — Protopterus Spyware - C2 HTTP(S) Beacon Endpoints

**c-uri-host:**
- `m.needtowatchthelist.com`
- `needtowatchthelist.com`
- `pcstroretimmyfor4.com`
- `.needtowatchthelist.com`
- `.pcstroretimmyfor4.com`

**c-uri:**
- `/mldkent`
- `/currenttaskabour/`
- `/abourcurrenttask/`
- `/abouttaskcurrent/`
- `/tettabetta/`

## Sources

- https://citizenlab.ca/research/surfacing-malware-targeting-azerbaijani-civil-society
- https://accessnow.org/azerbaijan-malware-tech-report
