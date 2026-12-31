# citrix-netscaler-session-hijack — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## authentication_bruteforce_login.yml — Citrix NetScaler Automated Login Scanning - Bare User-Agent

**cs-uri-stem:**
- `/cgi/login`

**c-useragent:**
- `Mozilla/5.0` (bare value, no browser/OS details appended)

## authentication_payload_planting.yml — Citrix NetScaler CVE-2026-88771 Root-Payload Planting via Login Name

**FailedLoginName (contains all):**
- `pitboss`
- `NSPPE`

**FailedLoginName (regex):**
- `^[A-Za-z0-9]{4}[0-9a-f]{5}(@b=|@echo)`

## proxy_samlauth_exploit.yml — Citrix NetScaler CVE-2026-19490 SAMLAuth RelayState Exploit Attempt

**cs-uri-stem:**
- `/cgi/samlauth`

**cs-uri-query:**
- `RelayState=Y3R4P`

**http_request_body (WAF/full-request logs only):**
- `RelayState=Y3R4P`

## proxy_session_hijack_indicators.yml — Citrix NetScaler Session-Hijack Usage After CVE-2026-19490 Bypass

**cs-username:**
- `anonymous`

**cs-uri-query:**
- `clientless`

**cs-uri-stem:**
- `/cvpn/`

## Non-indicators / explicitly NOT published

- Attacker source IP / C2 server address for the Dec 24, 2026 campaign — SOCRadar
  deliberately masked this (paywalled on the SOCRadar platform), since the exposed
  gateway list may still point at unpatched organizations.
- File hashes — the CVE-2026-88771 root payload never successfully executed; no
  payload hash was recovered/published.
- NSC_AAAC is the legitimate NetScaler session cookie NAME, not itself a malicious
  indicator — it is only suspicious when issued with no preceding authenticated
  login event (see proxy_session_hijack_indicators.yml falsepositives).

## Sources

- https://thehackernews.com/2026/12/hacker-exploits-critical-citrix.html
- https://socradar.io/blog/cve-2026-19490-netscaler-mass-exploitation/
