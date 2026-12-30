# ansible-galaxy-compromise — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event_malicious_collection_artifacts.yml — Ansible Galaxy Compromise - Malicious Collection Artifacts on Disk

**TargetFilename:**
- `/doc_fragments/pwnfrag.py`
- `\doc_fragments\pwnfrag.py`
- `/pwn/pwnfrag.py`
- `\pwn\pwnfrag.py`

## process_creation_import_worker_anomalous_behavior.yml — Package Registry Import/Doc-Generation Worker Anomalous Behavior

**ParentImage:**
- `ansible-doc`
- `galaxy-importer`
- `galaxy_importer`
- `galaxy-ng`

**Image:**
- `/sh`
- `/bash`
- `/curl`
- `/wget`
- `/python3`
- `/python`
- `/nc`
- `/ncat`

**CommandLine:**
- `169.254.169.254`

## process_creation_malicious_collection_install.yml — Ansible Galaxy Compromise - Malicious PoC Collection Name Install

**Image:**
- `/ansible-galaxy`

**CommandLine:**
- `collection install`
- `role install`
- `(^|[^A-Za-z0-9_])(exfilpoc|exfilprobe[2-5]?)($|[^A-Za-z0-9_])`

## Sources

- https://stepsecurity.io/blog/ansible-galaxy-compromise-what-we-verified-how-to-check-exposure
- https://lava.security/blog/ansible-galaxy-zero-day-breach
- https://dev.to/axrisi/ansible-galaxy-zero-day-breach-how-ansible-doc-leaked-prod-secrets-1apc
- https://github.com/ansible/galaxy_ng/commit/8dc9a6bbf5febf8fc697b0b33d579ae2dc91f655
