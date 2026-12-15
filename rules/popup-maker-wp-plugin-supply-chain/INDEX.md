# popup-maker-wp-plugin-supply-chain — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — Popup Maker Supply Chain - Malicious PHP Probe File Under wp-content/uploads

**TargetFilename:**
- `wp-content/uploads/`
- `.*/fz[0-9a-z]{6}\.php$`

## file_event.yml — Popup Maker Supply Chain - Fake WP Uploads Manager Plugin File Artifacts

**TargetFilename:**
- `wp-content/plugins/wp-uploads-manager/`
- `/xjox-`

## file_event.yml — Popup Maker Supply Chain - Recovered Malicious Loader Hash Match

**Hashes:**
- `b587b7d74b3d09e07f50fa413abdd6d16a73b3724bfac60cebc3cb80bc8f5589`

## network_connection_recon.yml — Popup Maker Supply Chain - Incident-Specific Stolen-Credential Login Source IP Activity

**src_ip:**
- `161.97.157.182`
- `120.24.47.192`

## proxy_webserver.yml — Popup Maker Supply Chain - Malicious wpopupmakerr Domain Request

**c-uri-host:**
- `wpopupmakerr.com`
- `.wpopupmakerr.com`

## proxy_webserver.yml — Popup Maker Supply Chain - Server-Side Fetch to Malicious Loader/Probe Path

**cs-uri:**
- `^https?://wpopupmakerr\.com/(c-assets/loader\.js|07ca0686dde1/wp-cron-health\.php)$`

## wordpress_persistence_behavioral.yml — Popup Maker Supply Chain - WordPress Persistence Option/Cron Naming Pattern (manual note)

Not auto-extracted by `generate_ioc_index.py` (its `cron_hook`/`option_name`
fields aren't in the script's IOC_FIELD_HINTS list — this is a
behavioral/naming-pattern rule, not a discrete indicator list). Logged here
manually per the publishing convention for that case:

**cron_hook:**
- `xjox_hb`

**option_name (regex):**
- `^xjox_[0-9a-f]{6}_cfg$`

## Sources

- https://www.wordfence.com/blog/2026/12/popup-maker-supply-chain-compromise/
- https://dev.to/hackerme/popup-maker-supply-chain-attack-update-without-wp-admin-3mm9
