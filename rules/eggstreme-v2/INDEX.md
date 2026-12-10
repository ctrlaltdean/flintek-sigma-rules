# eggstreme-v2 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — EggStreme v2 - Malicious C2 Domain DNS Query

**query:**
- `rodosdeals.com`
- `eusurvey.org`
- `fsstore.org`
- `bigitx.com`
- `laichingte.net`
- `rishra.net`
- `osaweb.org`
- `precontact.org`
- `siliconmetal.net`
- `dalkeys.com`
- `salariedemployment.com`
- `mepintei.com`
- `readyui.net`
- `hostkbc.com`
- `fetraa.com`
- `konledge.com`
- `kiakzo.com`
- `whosecity.org`
- `flowtide.org`
- `naeal.org`
- `addadhd.net`
- `sealtribute.org`
- `gbbmv.org`
- `logidash.net`
- `greenat.org`
- `ronaldmooremd.net`
- `vepress.org`
- `dservicos.com`
- `saluxestore.com`
- `oknostr.com`
- `kypirc.org`
- `sgko.net`
- `eworkify.com`
- `kazinovavada.com`
- `ecomvisu.com`
- `brushux.com`
- `webpirat.net`
- `safiasol.com`
- `owark.org`
- `renoveair.com`
- `padau.org`
- `zonaimpo.com`
- `ageniu.org`
- `.rodosdeals.com`
- `.eusurvey.org`
- `.fsstore.org`
- `.bigitx.com`
- `.laichingte.net`
- `.rishra.net`
- `.osaweb.org`
- `.precontact.org`
- `.siliconmetal.net`
- `.dalkeys.com`
- `.salariedemployment.com`
- `.mepintei.com`
- `.readyui.net`
- `.hostkbc.com`
- `.fetraa.com`
- `.konledge.com`
- `.kiakzo.com`
- `.whosecity.org`
- `.flowtide.org`
- `.naeal.org`
- `.addadhd.net`
- `.sealtribute.org`
- `.gbbmv.org`
- `.logidash.net`
- `.greenat.org`
- `.ronaldmooremd.net`
- `.vepress.org`
- `.dservicos.com`
- `.saluxestore.com`
- `.oknostr.com`
- `.kypirc.org`
- `.sgko.net`
- `.eworkify.com`
- `.kazinovavada.com`
- `.ecomvisu.com`
- `.brushux.com`
- `.webpirat.net`
- `.safiasol.com`
- `.owark.org`
- `.renoveair.com`
- `.padau.org`
- `.zonaimpo.com`
- `.ageniu.org`

## file_event.yml — EggStreme v2 - Known Malicious File Hash (MD5)

**Hashes:**
- `a363c1529033fb6017985ce07ab0ad57`
- `5e21c73c6e055b67ce1d3311092e09f1`
- `b89966529371bd7585c83267ea6d17d6`
- `0f2404810a20ad1c265a94cf7643e38f`
- `2848d5f1a827b70827e4e17497e33946`
- `fac380128a04ffc5b8f175071622e885`
- `6f920aa7d2e48d1c2a201eb119ba20f1`
- `467566ff6573d84b927baf37acf11047`
- `197be742fc81bbc87e5f66d1a4a9af92`
- `a1da36e1225a3d08ae647980250f43d0`
- `cd030f106eada108715e99a4661f7fd4`
- `02bbe7c4e8c81591eeead465267c387f`
- `fa6ac593fb42c75b6d7480732ae5d771`
- `bf92d164efa6d7c86012d69348ba9cb0`
- `d377331a38fbe7e2768a05dd2a3ed845`
- `8df8e1cae7ffd964d7c1209ef3e63d38`
- `4cfb49f749b75941f1cff59b7cf92e53`
- `8b88eb038251be49b1ae78406d817610`
- `cbd2d377a041a31bdf94ff95bf37d352`
- `5f346bb4973007f0a679afc099bd4010`
- `ce680e28839c78437dba61e5588bca5f`
- `c4ac274575408ca1326e9ee2295f811f`
- `8ad958676e67ff70d1b2b95851de6d5d`
- `2e454e32415465d4879adc5f94d56597`
- `8893b084ebeac392b8bb10976a710685`
- `eae056d2c96fc0928bd1ab4c704085be`
- `2e2c27626f1340666d5bd396b4f7d742`
- `e5929aa608ae036c1959a74ba069ecd8`
- `a7e14a929591d2dbb5944c58d11db695`
- `c1fa8edfb7eeda76d08c59ddf0afe70f`
- `ce51ef02d590386a0ef981c7f232a376`
- `c6a517196413439f7b9712ebd544b46b`
- `5744d32fd840d5a619af67457658f322`
- `006253a6982d7eac613993943bd99251`
- `834b7a93b6666d7edf52f7bb09644b27`
- `9bde75d0570cadc599707fc03f9ce269`
- `e29f204bb85c61c338b72a96196126bf`

## network_connection.yml — EggStreme v2 - C2 Network Connection

**DestinationIp:**
- `45.115.225.73`
- `109.248.24.84`
- `149.104.109.230`
- `221.128.249.228`
- `45.221.112.129`
- `141.98.215.76`
- `49.157.46.200`
- `103.18.229.206`
- `49.157.47.158`
- `141.98.215.91`
- `165.154.58.112`
- `154.90.32.171`

## Sources

- https://www.bitdefender.com/en-us/blog/businessinsights/eggstreme-malware-revises-architecture-infrastructure
- https://github.com/bitdefender/malware-ioc/blob/master/2026_11-eggstreme-iocs.csv
