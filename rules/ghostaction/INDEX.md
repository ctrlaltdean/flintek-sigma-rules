# ghostaction — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — GhostAction GitHub Actions Supply Chain - Malicious Domain DNS Query

**query:**
- `carte-avantage.com`
- `bold-dhawan.45-139-104-115.plesk.page`
- `objective-hopper.45-139-104-115.plesk.page`
- `my-github.com`
- `.my-github.com`
- `.oast.fun`

## filehash.yml — GhostAction / PolinRider Co-Infection - Known Malicious File Hash

**Hashes:**
- `b59e598ded824c7318ca9fae4e9a6d98c9600873677ece7d9896870e3e7ced8e`
- `7ba0a30eabfa46008d6417532533199bbf351b27f3841477e9133f43fb404d24`
- `284d167f51c93b90100b7faeaec971959c1f8bb642e7ea0de50190a5a306f3d8`

## network.yml — GhostAction GitHub Actions Supply Chain - C2 Network Connection

**DestinationIp:**
- `193.32.204.199`
- `170.39.218.2`
- `45.139.104.115`

## process_creation.yml — GhostAction GitHub Actions Supply Chain - curl Exfiltration Command on Runner

**CommandLine:**
- `curl`
- `-X POST`
- `--request POST`
- `193.32.204.199`
- `my-github.com`

## proxy.yml — GhostAction GitHub Actions Supply Chain - Secret Exfiltration HTTP Request

**c-uri:**
- `193.32.204.199`
- `my-github.com`

**c-uri-stem:**
- `/api/workflow/receive`
- `/c2/`

**c-uri-query:**
- `?c=monami`
- `inj=`

## Sources

- https://blog.fiscybersec.com/ghostaction-when-github-becomes-a-software-supply-chain-weapon
- https://cybersecuritynews.com/ghostaction-supply-chain-campaign/
- https://cybersecuritynews.com/ghostaction-github-repo-attack/
- https://www.decryptiondigest.com/blog/ghostaction-github-actions-supply-chain-2026
