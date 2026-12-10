# cpguard — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## filehash.yml — cPGuard OpsShield Update Hijack - Malicious Update Script Hash Match

**Hashes:**
- `2c2acd988da531d133d0e17f245c49bf15781278f837543d18c95e8410eabd38`
- `ffd7a47f65fa1244429baa936ae94be54676b53d2f88bc39564f24e22011de8a`
- `d73919af84bf46de941db85e27fd1abc65701ef9ce6cf33bb27c5397f4a41c26`
- `6add0201e9a3d02de772d561d05e0da86eb1c538686753b7adcc3aedf7366f77`

## network.yml — cPGuard OpsShield Update Hijack - Known Attacker Source IP

**src_ip:**
- `94.183.188.91`

## persistence.yml — cPGuard OpsShield Update Hijack - Backdoor Shell, Loot Staging and Cron Persistence

**TargetFilename:**
- `cpguard-v58812-i91511`
- `/var/tmp/.cpg91511_sh`
- `/var/tmp/.cpg91511`
- `/var/tmp/.i93677`
- `/etc/cron.d/i93677`

## proxy.yml — cPGuard OpsShield Update Hijack - Webshell Probe Files and Exfil Endpoint Pattern

**cs-uri-stem:**
- `/i90248_probe.txt`
- `/i90573_probe.txt`
- `/i90573_sh.php`
- `/i90573_x.php`
- `/i9\d{4}_(probe\.txt|sh\.php|x\.php)$`
- `_rx.php`

## Sources

- https://opsshield.com/notice/cpguard-update-channel-compromise.html
- https://opsshield.com/notice/security-incident-disclosure-servermanage.html
- https://www.securityweek.com/malicious-cpguard-updates-served-in-opsshield-supply-chain-attack/
- https://www.bleepingcomputer.com/news/security/hackers-hijack-cpguard-autoupdate-to-deploy-backdoor-steal-data/
- https://thehackernews.com/2026/11/cpguard-update-channel-hijacked-to.html
