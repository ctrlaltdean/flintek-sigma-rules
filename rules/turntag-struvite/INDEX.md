# turntag-struvite — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — TURNTAG STRUVITE Attacker Tooling Hash - Identification Only

**Hashes:**
- `4c0d67fdab92933c689ab94945bdf8d789aaded6ef280a153c5e103a342826d5`
- `185a1e95936d640b034a5ac66ad54fea1de4031b12aa16ebd42b331dc7cd3d1a`

## network_connection.yml — CIP Tag Write Service - TURNTAG/STRUVITE Pattern (Allowlist Required)

**Manual note (this is a behavioral/correlation rule, not a discrete-IOC rule):**
The index generator picked up `cip_service` values (`0x4D`, `0x53`, `0x4E`) below
because the field name contains the substring "ip" and matched the generator's
IOC-field heuristic — these are **generic CIP protocol service codes** (Write
Tag, Write Tag Fragmented, Read Modify Write Tag), not threat-actor-specific
indicators. Any legitimate Rockwell Automation HMI/engineering workstation
traffic uses these same service codes. This rule's actual detection logic is
behavioral: it flags these CIP write-class services on TCP/44818, which only
becomes a meaningful indicator of the TURNTAG/STRUVITE technique once combined
with the site-specific HMI/engineering-workstation source-IP allowlist
documented (as a commented-out template) in the rule file itself. There is no
discrete attacker-specific IOC (hash/domain/IP) to list for this file — see
the rule's `description` and `falsepositives` fields for the full behavioral
logic and deployment requirements.

**cip_service (CIP protocol codes referenced by the rule, not unique IOCs):**
- `0x4D` (Write Tag)
- `0x53` (Write Tag Fragmented)
- `0x4E` (Read Modify Write Tag)

## Sources

- https://hub.dragos.com/hubfs/Reports/dragos-intel-brief-turntag-2026.pdf
- https://dragos.com/blog/turntag-ics-malware-struvite
