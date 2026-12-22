# clickdimensions-app-secrets — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## network_connection.yml — ClickDimensions App Secret Abuse - Confirmed C2/Abuse Network Ranges

**DestinationIp:**
- `38.179.74.0/24`
- `149.126.93.0/24`
- `154.64.155.0/24`

## network_connection_ua_correlated.yml — ClickDimensions App Secret Abuse - Suspicious User-Agent Correlated with Confirmed Ranges

**DestinationIp:**
- `38.179.74.0/24`
- `149.126.93.0/24`
- `154.64.155.0/24`

**http_user_agent (AND-required with the IP ranges above — not added by the auto-extractor's field-hint list, listed manually for completeness):**
- `Python-urllib/3.12`
- `python-requests/2.34.2`

## network_connection_ua_only_noisy.yml — ClickDimensions App Secret Abuse - User-Agent Only (NOISY, Low Confidence)

**http_user_agent (standalone, NOT added by the auto-extractor's field-hint list, listed manually — HIGH FALSE POSITIVE RATE, see falsepositives note in the rule):**
- `Python-urllib/3.12`
- `python-requests/2.34.2`

## Sources

- https://www.esentire.com/security-advisories/clickdimensions-application-secrets-abused-to-access-microsoft-cloud-environments
- https://thehackernews.com/2026/12/clickdimensions-takes-platform-offline.html
