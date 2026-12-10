# sys010 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — SYS010 Malvertising - Malicious Domain Query

**query:**
- `wallpapersengine.com`
- `gover.top`
- `wallpapers.top`
- `upfiles.top`
- `4kwallpapers.top`
- `wallpaper-engine.pro`
- `pcsofts.site`
- `scontent.storys.top`
- `content.document-hub.top`
- `static.docs-helper.top`
- `best-pc-softs.top`
- `cdn.static-contents.com`
- `cdn.httplivelywallpaper.app`
- `shashen.top`
- `okara.top`
- `pitanie.top`
- `volosy.top`
- `geliang.top`
- `sybase.top`
- `avela.top`
- `bmap.top`
- `keshen.top`
- `grosir.top`
- `rarer.top`
- `svc.workplace-local.com`
- `schools-account.com`
- `lelebag.com`
- `porugo.com`
- `openmagic.net`
- `esora.top`
- `merio.top`
- `dnow.top`

## filehash.yml — SYS010 Malvertising - Known Malicious File Hash

**Hashes:**
- `419f95a427116725e8eb691a53afacaf71ca023139b3f78d51edf66d332b5ec9`
- `3d155fb874cbef9bf44cff125520a437e791e6faf33efb9f5937097a99f6d31e`
- `a1e3c512e1b8036d3c2fd2cc7bbefad7b2919000be169db110f1e32e8a085201`
- `5f5f2d9a34e03dc59530173a1315c344dc690acee3cd7a65c3ff72da65ca68a9`
- `92686bac718b5853bc26abeafe3bd0d5a542060c94a8715e76dc1a62834f6691`

## process_creation.yml — SYS010 Malvertising - PHP Loader Persistence Task Execution

**Image:**
- `\wscript.exe`
- `\php.exe`

**CommandLine:**
- `php.vbs`
- `base.php`
- `bootstrap.php`

## Sources

- https://www.bitdefender.com/en-us/blog/labs/sys010-reloaded-malvertising-campaign-targeting-meta-business-accounts
