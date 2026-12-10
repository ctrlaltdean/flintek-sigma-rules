# armory-castle-vcenter — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — ARMORY CASTLE LAZYBONES Path or BONESAW Signer Extraction Artifact

**TargetFilename:**
- `/usr/bin/vmtoolscs`
- `/temp/extracted_tenant_signer_[^/]+/(anon_[^/]+_data\.mdb|[^/]+-tenantcredential-[0-9]+\.(key\.pem|key\.der|leaf\.pem|chain\.pem|context\.json))$`

## network_connection.yml — ARMORY CASTLE Suspected Obfuscation Network IP Connection

**SourceIp:**
- `103.147.251.5`
- `103.190.38.3`
- `118.174.128.34`
- `118.174.128.36`
- `118.174.128.38`
- `176.9.89.66`
- `185.71.15.109`
- `220.121.128.41`
- `222.108.77.44`
- `61.216.56.127`
- `81.45.89.43`

**DestinationIp:**
- `103.147.251.5`
- `103.190.38.3`
- `118.174.128.34`
- `118.174.128.36`
- `118.174.128.38`
- `176.9.89.66`
- `185.71.15.109`
- `220.121.128.41`
- `222.108.77.44`
- `61.216.56.127`
- `81.45.89.43`

## process_creation.yml — ARMORY CASTLE BEARBONES Observed Temporary SSH Listener Execution

**Image:**
- `/tmp/dbr`

**CommandLine:**
- `\s-R(\s|$)`
- `\s-p\s+(53|33992)(\s|$)`

## Sources

- https://cloud.google.com/blog/topics/threat-intelligence/armory-castle-exploits-vsphere
