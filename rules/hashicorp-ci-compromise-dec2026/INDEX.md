# hashicorp-ci-compromise-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — HashiCorp CI/CD Compromise - Attacker Tunnel/Webhook Domain Lookup

**query:**
- `7feffc3d6d4b50.app.lhr.life`
- `196135808be492.app.lhr.life`
- `euploading.com`
- `.euploading.com`

## filehash.yml — HashiCorp CI/CD Compromise - Malicious Workflow File Hashes

**Hashes:**
- `B591500BF67C50C3699C9CB840693777BB212FCD77BCA7F5278D29459978C9E6`
- `C2948AFBE9EA1037EE61FBEF22095A2A5D98B1BFDE2CF826261DB8B599DF35A3`
- `3CF8FCBB7B6C5DBE56D8A34915CC402506CB28A7823A8DD265C753EDBE07C5FB`
- `03AD5657D38FEEAA62075396454A4BEF50C7CBFB1D6B20F91304ADD5914FE4C5`
- `9B5F9250957E8D8C49FC464B744898ABF1C864F612ADC8E7AB634D0109CF7EC3`

## network_connection.yml — HashiCorp CI/CD Compromise - Attacker Exfil IP Connection

**DestinationIp:**
- `32.197.127.15`
- `82.47.0.124`
- `154.192.25.245`
- `84.75.40.249`

**DestinationPort:**
- `8443`
- `18739`

## proxy_requests.yml — HashiCorp CI/CD Compromise - Attacker Webhook.site Exfil Request

**c-uri-host:**
- `webhook.site`

**c-uri-stem:**
- `b003ebe2-4161-4934-b29d-87c2d832cc20`
- `88fb5a7f-e8b2-4ed6-8a06-7697880de032`
- `c77b265c-4882-43f1-ac7e-46329ec6b1a2`
- `2468c25b-f7a5-4e50-bd26-cd0bae4e44e8`

## Sources

- https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
- https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline
- https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-9-2026/78844
- https://opensourcemalware.com/blog/hashicorp-suffers-multiple-hacks
- https://www.kodemsecurity.com/resources/hashicorp-ci-breach
