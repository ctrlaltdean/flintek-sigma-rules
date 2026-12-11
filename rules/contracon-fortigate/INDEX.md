# contracon-fortigate — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event_hashes.yml — Contracon FortiGate Campaign - Known EDR-Killer, ESXi Locker and Krybit Client Hashes

**Hashes:**
- `14507130b07bba7199f96dc3da7aedfd230ec3bc3188378293cfb4c3314320c8`
- `470d681572ffde9b13e680d069be86bbba37120e4855e64efadc7aeb7cdf699d`
- `51589e0248f8362f2e5a99911ec6038e2551f6d5edc41b111a497258da6fffd0`

## file_event_ransomware.yml — Contracon Ransomware - Encrypted File Extension and Ransom Note Artifacts

**TargetFilename:**
- `.t3zkep`
- `\README-CONTRACON.txt`
- `/README-CONTRACON.txt`

## network_connection.yml — Contracon FortiGate Campaign - Operator Staging and Krybit Exfil Infrastructure

**DestinationIp:**
- `185.103.164.75`
- `109.104.134.209`
- `65.108.233.211`

**DestinationPort:**
- `8443`

## Sources

- https://cyber.hendryadrian.com/article/21452/socradar-links-contracon-affiliate-operation-to-the-gentlemen-code-and-krybit
- https://socradar.io/blog/contracon-ransomware-the-gentlemen-krybit/
- https://www.bleepingcomputer.com/news/security/exposed-ransomware-server-reveals-238-compromised-fortigate-firewalls/
- https://secnews.co.uk/2026/12/contracon-ransomware-exposed-server-238-fortigate-forticloud-sync-backdoor/
- https://cybersixt.com/a/dbVa4sjK8sKGStvesr56WF
