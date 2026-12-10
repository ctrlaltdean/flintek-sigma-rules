# gt13-checkpoint-smcompromise — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — GT13 Check Point Server Intrusion Campaign - newpayapp.com Infrastructure

**query:**
- `newpayapp.com`
- `.newpayapp.com`

## file_event.yml — GT13 Check Point Server Intrusion - Linux Persistence Artifacts

**TargetFilename:**
- `/etc/ld.so.preload`
- `/usr/lib/.libproc.so`

## network_connection.yml — GT13 Check Point Server Intrusion Campaign - ExpressVPN Egress IP Contact

**DestinationIp:**
- `216.73.161.130`
- `216.73.161.123`

## webserver.yml — GT13 Check Point Server Intrusion Campaign - Rejetto HFS CVE-2026-61500 loginSrp1 Probing

**cs-uri-stem:**
- `loginSrp1`

## Sources

- https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign
- https://www.securityweek.com/check-point-security-management-servers-hacked-in-ai-assisted-campaign/
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://www.bleepingcomputer.com/news/security/cisa-orders-feds-to-patch-critical-hfs-flaw-exploited-in-attacks-by-thursday/
