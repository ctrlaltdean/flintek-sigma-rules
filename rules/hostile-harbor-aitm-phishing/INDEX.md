# hostile-harbor-aitm-phishing — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_proxy_domains.yml — Hostile Harbor AitM Phishing Kit - Malicious Landing/C2 Domain DNS Query

**query:**
- `deck-luck.com`
- `yjmssdxcsi.jacobsncompany.com`
- `pvfzfufzek.plandekl.pl`
- `thdferjgfq.zimageeditor.com`
- `1cb1532c.doc-expired.pages.dev`
- `shelngroup.com`
- `.deck-luck.com`
- `.yjmssdxcsi.jacobsncompany.com`
- `.pvfzfufzek.plandekl.pl`
- `.thdferjgfq.zimageeditor.com`
- `.1cb1532c.doc-expired.pages.dev`
- `.shelngroup.com`
- `manlivep.org`
- `gqitipysyn.xavofflence.com`
- `fenimoraxu.com`
- `samoaworshipcentre.shop`
- `knjigovodstvo-actormm.com`
- `kvmfindr.xyz`
- `.manlivep.org`
- `.gqitipysyn.xavofflence.com`
- `.fenimoraxu.com`
- `.samoaworshipcentre.shop`
- `.knjigovodstvo-actormm.com`
- `.kvmfindr.xyz`
- `marutizeolite.com`
- `.marutizeolite.com`
- `uvqyzxjggd.prestigewaterestate.com`
- `.uvqyzxjggd.prestigewaterestate.com`

## dns_proxy_domains.yml — Hostile Harbor AitM Phishing Kit - Malicious Lure/Landing URL Request

**c-uri:**
- `//grupocapp.com/sharedDir`

## entra_id_signin.yml — Hostile Harbor AitM - Rogue NO_DEVICE TOTP Authenticator Registration

**TargetResources:**
- `NO_DEVICE`

## network_connection_ips.yml — Hostile Harbor AitM Phishing Kit - Takeover/Relay IP Network Connection

**DestinationIp:**
- `159.198.75.197`
- `2a02:4780:75:359a::1`
- `203.161.62.196`
- `199.192.16.96`
- `209.74.64.63`
- `203.161.52.116`
- `203.161.44.206`
- `104.207.65.209`

## Sources

- https://www.huntress.com/blog/hostile-harbor-phishing-kit
- https://www.bleepingcomputer.com/news/security/hostile-harbor-phishing-kit-hijacks-microsoft-365-accounts-in-seconds/
- https://intel.threadlinqs.com/threat/TL-2026-8272
- https://intel.threadlinqs.com/threat/TL-2026-8369
