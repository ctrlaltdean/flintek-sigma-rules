# react2shell-litellm-masterkey-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## network_connection_c2.yml — React2Shell LiteLLM Master Key Theft - Confirmed Compromise Source IP

**DestinationIp:**
- `172.86.86.97`

**SourceIp:**
- `172.86.86.97`

## network_connection_recon.yml — LiteLLM Gateway Honeypot Recon Source IP - Unsuccessful Credential Theft Attempt

**DestinationIp:**
- `192.255.229.92`

**SourceIp:**
- `192.255.229.92`

## webserver_litellm_api_abuse.yml — LiteLLM Master-Key Abuse - Fraudulent Virtual Key Minting via /key/generate

**cs-uri-stem:**
- `/key/generate`

(Correlation context, not matched by this rule's condition: enumeration
endpoints /key/list, /key/info, /model/info, /customer/list,
/global/spend/report, /spend/logs, /config, /config/yaml - implement as
a preceding-event lookup in your SIEM's correlation layer, per the rule's
description.)

## Hunting query reference (not expressible as a Sigma rule)

Lupovis's own blog gives a direct database-side hunting query for the
fraudulent-virtual-key pattern, run against the LiteLLM Postgres backend:

```sql
SELECT token, key_alias, created_at, max_budget, models, user_id
FROM "LiteLLM_VerificationToken"
WHERE created_at > now() - interval '120 days'
  AND (max_budget IS NULL OR max_budget >= 10000 OR key_alias ILIKE '%audit%')
ORDER BY created_at DESC;
```

This queries LiteLLM's own application database table directly, not a
generic log event stream Sigma's `product`/`category`/`service` logsource
model is built to describe - there is no SigmaHQ-recognized `database`/
`application` logsource for an arbitrary app-specific Postgres table, and
forcing it into one (e.g. a generic `sql` category) would produce a rule
that only works against a hand-built audit-log export of this exact query's
output, not a backend any real SIEM ingests out of the box. Per the skill's
guidance, this is documented here as a hunting-query reference rather than
published as a Sigma YAML rule. Run it directly against your LiteLLM
proxy's database on a recurring basis instead.

## Sources

- https://lupovis.io/blog/litellm-gateways-ai-provider-keys-two-crews
- https://thehackernews.com/2026/12/react2shell-attacker-steals-litellm.html
- https://darkwebinformer.com/hackers-use-react2shell-to-steal-litellm-and-ai-provider-keys
- https://www.security.com/threat-intelligence/mooncrack-ai-gateway-credential-theft
