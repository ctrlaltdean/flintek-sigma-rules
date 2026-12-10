# gt13-checkpoint-hfs — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event_persistence.yml — GT13 HFS Hop Box - ld.so.preload Implant Persistence Artifact

**TargetFilename:**
- `/etc/ld.so.preload`
- `/usr/lib/.libproc.so`

## file_event_ssh_authorized_keys.yml — GT13 HFS Hop Box - SSH Key Added to Root authorized_keys

**TargetFilename:**
- `/root/.ssh/authorized_keys`

## process_creation_attacker_tooling.yml — GT13 HFS Hop Box - Named Attacker Tooling Script Execution

**Image:**
- `/python`
- `/python3`

**CommandLine:**
- `comb.py`
- `ssh_comb.py`
- `ssh_spray.py`
- `spray_portal.py`
- `exploit.py`

## Sources

- https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign
- https://labs.cloudsecurityalliance.org/research/csa-research-note-gt13-ai-driven-checkpoint-management-compr/
- https://www.securityweek.com/check-point-security-management-servers-hacked-in-ai-assisted-campaign/
- https://www.bleepingcomputer.com/news/security/hackers-compromise-check-point-servers-in-22-organizations/
