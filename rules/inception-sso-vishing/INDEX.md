# inception-sso-vishing — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — DNS Query to Inception/O-UNC-053 SSO Vishing Phishing Domains

**query:**
- `legal-duolingo.com`
- `activisionblizzard-legal.com`
- `legal-morningstar.com`
- `legal-westernunion.com`
- `legal-ea.com`
- `legal-dropbox.com`
- `legal-riotgames.com`
- `legal-indeed.com`
- `legal-creditkarma.com`
- `legal-vrtx.com`
- `legal-aexp.com`
- `legal-expeditors.com`
- `legal-twitch.tv`
- `legal-lvmh.com`
- `legal-amd.com`
- `legal-carvana.com`
- `legal-pepsico.com`
- `legal-caesars.com`
- `legal-rbi.com`
- `legal-grubhub.com`
- `legal-lucidmotors.com`

## proxy.yml — HTTP(S) Request to Inception/O-UNC-053 SSO Vishing Phishing Domains

**c-uri-host:**
- `legal-duolingo.com`
- `activisionblizzard-legal.com`
- `legal-morningstar.com`
- `legal-westernunion.com`
- `legal-ea.com`
- `legal-dropbox.com`
- `legal-riotgames.com`
- `legal-indeed.com`
- `legal-creditkarma.com`
- `legal-vrtx.com`
- `legal-aexp.com`
- `legal-expeditors.com`
- `legal-twitch.tv`
- `legal-lvmh.com`
- `legal-amd.com`
- `legal-carvana.com`
- `legal-pepsico.com`
- `legal-caesars.com`
- `legal-rbi.com`
- `legal-grubhub.com`
- `legal-lucidmotors.com`

## Sources

- https://www.reversinglabs.com/blog/threat-researchers-notebook-sso-vishing-campaign-associated-with-emerging-inception-extortion-group
- https://www.bleepingcomputer.com/news/security/new-inception-extortion-gang-launches-large-scale-vishing-campaign
- https://www.infosecurity-magazine.com/news/inception-extortion-sso-vishing
