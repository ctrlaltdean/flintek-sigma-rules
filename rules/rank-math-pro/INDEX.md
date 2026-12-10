# rank-math-pro — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — Rank Math PRO Supply Chain - Malicious C2 Domain DNS Query

**query:**
- `rank1cdn.com`
- `.rank1cdn.com`

## file_event.yml — Rank Math PRO Supply Chain - Backdoor File Artifacts

**TargetFilename:**
- `wp-includes/class-wp-cache-util.php`
- `/wp-content/`
- `.cache`

## wordpress_application.yml — Rank Math PRO Supply Chain - Rogue Admin, Malicious Options and Cron Indicators

**CommandLine:**
- `#ms6v46`

## Sources

- https://rankmath.com/kb/pro-3-0-123-security-incident/
- https://www.wordfence.com/blog/2026/10/rank-math-seo-pro-3-0-123-malware/
- https://www.securityweek.com/rank-math-pro-wordpress-plugin-compromised-in-supply-chain-attack/
