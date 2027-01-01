# foxit-admin-console-entra-abuse — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## network_connection_attacker_ip.yml — Foxit Integration Service Principal Sign-In From Known Attacker IP

**IPAddress:**
- `149.88.98.71`

## network_connection_nonegress_signin.yml — Foxit-Named Application Client Secret Sign-In From Non-Foxit Egress Address

**ServicePrincipalName:**
- `foxit`

**IPAddress:**
- `52.6.134.71`
- `35.183.242.200`
- `52.65.244.216`
- `3.64.29.211`

## Sources

- https://www.foxit.com/support/security-advisories/
- https://support.huntress.io/hc/en-us/articles/59151618217235-2026-December-Foxit
- https://www.esentire.com/security-advisories/foxit-application-secrets-used-to-access-microsoft-cloud-environments
