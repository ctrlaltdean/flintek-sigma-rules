# corpmdm-pavinloader-ggol — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — CorpMDM/PavinLoader/GGOL Freight Campaign - DNS Queries

**QueryName:**
- `cargo-portal-europe.com`
- `gps-trucking.com`
- `carriers-access.com`
- `registrations-logistics.com`
- `registrations-logistic.com`
- `eurotransportportal.com`
- `logistics-carriers.com`
- `.cargo-portal-europe.com`
- `.gps-trucking.com`
- `.carriers-access.com`
- `.registrations-logistics.com`
- `.registrations-logistic.com`
- `.eurotransportportal.com`
- `.logistics-carriers.com`

## file_hashes.yml — CorpMDM/PavinLoader/GGOL Freight Campaign - Known File Hashes

**Hashes:**
- `SHA256=F86AAA903207427491C4C728049BEFCE7F2DCA88824032D42FB983EB286A5EC8`
- `SHA256=61954BAB16DF91E7A1C940A2BDD5A5CF3C61B529A7C75A5FF21AC78F15C61A86`
- `SHA256=DA35C8EBC3FF6670B24ABA1E04206A01A3EA17C6B045F8FC15F5C37CABFEEF7C`
- `SHA256=E1931B65C2701C6EF4169B80FD9657C3121DB261EAFCF9401FE64FB07AEEC39C`
- `SHA256=1B9CA1627746A2530C25D02623C33E61892E9ADB3639D1609A3B5DCEA5DA8A9F`
- `SHA256=9ECD2289AAD1A8EE6CDD18E0B6B9AE84A9EAC46984470D7BE183C69ABE933CB1`
- `SHA256=22D19BE14C05688B4BB1BC695798CA0E0905390ACB13F4C70C0B78B7A0AA744E`

## network_connection.yml — CorpMDM/PavinLoader/GGOL Freight Campaign - C2 and Panel Network Connections

**DestinationIp:**
- `69.55.61.82`
- `13.63.66.26`

**DestinationPort:**
- `3456`

## process_creation.yml — CorpMDM/PavinLoader/GGOL Freight Campaign - Renamed MSBuild Execution

**OriginalFileName:**
- `MSBuild.exe`

**Image:**
- `\MSBuild.exe`

## Sources

- https://cybersecuritynews.com/hackers-target-trucking-firms
- https://gbhackers.com/truckers-phone-calls-hijacking
- https://thecyberexpress.com/corpmdm-android-spyware-pavinloader
- https://www.broadcom.com/support/security-center/protection-bulletin/corpmdm-and-pavinloader-malware-distributed-in-campaign-targeting-european-freight-sector
- https://cyberveille.ch/posts/2026-12-23-campagne-ciblant-le-fret-europeen-spyware-corpmdm-loader-pavinloader-et-console-de-phishing-ggol
- https://intel.threadlinqs.com/threat/TL-2026-8958
