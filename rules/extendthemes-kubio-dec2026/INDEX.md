# extendthemes-kubio-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — ExtendThemes/Kubio Supply Chain - Malicious C2 Domain DNS Query

**query:**
- `kiingxross.com`
- `.kiingxross.com`

## file_artifacts.yml — ExtendThemes/Kubio Supply Chain - Rogue Plugin and Cloaking MU-Plugin Paths

**TargetFilename:**
- `/wp-content/plugins/wp-object-cache-ext/`
- `/wp-content/mu-plugins/`
- `class-wp-loader-`
- `lib-common-`
- `core-setup-`
- `wp-base-tools-`
- `site-fundamentals-`
- `class-wp-init-`
- `wp-init-lib-`
- `base-functions-`
- `core-init-`
- `wp-basic-lib-`
- `loader-common-`
- `wp-core-utils-`
- `wp-shim-`
- `lib-core-`
- `class-wp-compat-`
- `wp-session-handler-`
- `class-wp-cache-`
- `wp-object-store-`
- `class-wp-query-filter-`

## filehash.yml — ExtendThemes/Kubio Supply Chain - Known Malicious File Hashes

**Hashes:**
- `6835de73b11a807f08d06f4b014b0602`
- `8c3b89469d9d631db265e6a347c9ffa5`
- `355ca72748e466bbd467081c37502e14`

## proxy_requests.yml — ExtendThemes/Kubio Supply Chain - C2 Loader and Check-in Requests

**c-uri:**
- `^https?://([a-z0-9-]+\.)*kiingxross\.com/`
- `/c-assets/loader.js`
- `/07ca0686dde1/wp-cron-health.php`

## Sources

- https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/
- https://anonhaven.com/en/news/extendthemes-kubio-wordpress-supply-chain-attack/
- https://thelaymansecurity.com/kubio-extendthemes-supply-chain-compromise/
