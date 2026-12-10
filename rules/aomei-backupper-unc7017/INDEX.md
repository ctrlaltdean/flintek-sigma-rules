# aomei-backupper-unc7017 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — AOMEI Backupper Supply Chain (UNC7017) - Malicious Infrastructure DNS Query

**QueryName:**
- `.storage-data.com`
- `storage-data.com`

## filehash.yml — AOMEI Backupper Supply Chain (UNC7017) - Known CROSSROAD/SHINYROAD/ADAPTAGENT File Hashes

**Hashes:**
- `6670ab3f0434a42f33416f8354150b1701e7615f3cfa2f1635e54f8df0f6eec7`
- `11e576df44e9c9eef72b9f5b699291bcdb200a19130778ec231e5b0987b913ad`
- `130c3970f1c900191615b99d8be522d6a488a3d3b73938896ed937092007d96a`
- `9a58e8f49edf5644e5728f74cf36f560d3d486fa51db4db69d927963c7aca450`
- `b360b6db0c2b668317edc1504a7c39ef047f0d925c8f113b521f6724c157ae21`
- `9ed503c6a9a3a493fb859401e9ed469eed77ab9927341964d6dbfbfa6255aeba`
- `d167bc898e856da8a4003cb4dfc7de55fea109eee3cd64fc8999710314109464`
- `5837bc26a73cfb46ffd466cf889f03ce2f6a48f1f3fd42ec8be22189d51cab1e`
- `8fbaa74b27dc1e89abfc694e834378746f0ad37a688098c5f8f511410157c8b8`
- `4c0a75e0f62ddc0bb350c224fe996f3b2ab08dcb0d288231c61ffe9406c7045b`
- `4b4d25b3501519476f9a62a88a781e4f446f669280eb5e98c6b96eb6d3743431`
- `14b31918075e6130b9123158743db0a81e2d7bfcf6d39731ee7d9200a98cd591`
- `8c8090aca8ddb1cf968d2b810457e0cfce97c03cd721f70d2eca7f37f2681fc4`

## network.yml — AOMEI Backupper Supply Chain (UNC7017) - C2 Network Connection

**DestinationIp:**
- `8.218.65.184`
- `8.210.84.56`
- `47.239.60.117`

**DestinationPort:**
- `41397`
- `6800`

## process_creation.yml — AOMEI Backupper Supply Chain (UNC7017) - CROSSROAD Persistence and Execution Chain

**ParentImage:**
- `\Backupper.exe`
- `\ABNotify.exe`
- `\ABService.exe`

**Image:**
- `\upgrade-now.exe`
- `\schtasks.exe`

**CommandLine:**
- `/create`
- `RadminComponentRuntime`
- `NitroRuntime`

## proxy.yml — AOMEI Backupper Supply Chain (UNC7017) - Malicious Update Package Download

**c-uri:**
- `promotion.storage-data.com/download/abpopup/upgrade-now.zip`
- `promotion.storage-data.com/config/component.zip`
- `promotion.storage-data.com/config/en.zip`
- `promotion.storage-data.com/config/whitelist.ini`
- `storage.googleapis.com/aomeiupdate/upgrade-now.zip`
- `storage.googleapis.com/aomeiupdate/component.zip`

## Sources

- https://cloud.google.com/blog/topics/threat-intelligence/investigating-ephemeral-supply-chain-tampering
- https://www.bleepingcomputer.com/news/security/hackers-hijack-aomei-update-servers-to-secretly-spread-malware/
- https://www.manageengine.com/threat-analysis-lab/aomei-backupper-supply-chain-compromise.html
- https://slapopotamus.github.io/HuntPack/hunts/AOMEI-Backupper-UNC7017-ShinyRoad-Hunt.html
- https://www.securityweek.com/aomei-backupper-compromised-in-short-burst-supply-chain-campaign/
- https://thehackernews.com/2026/10/attackers-tampered-with-aomei.html
