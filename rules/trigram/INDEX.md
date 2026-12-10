# trigram — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — Trigram Campaign - DNS Queries to DPRK Infostealer Lure Domains

**query:**
- `fuelcouncil.ink`
- `mantle2council.xyz`
- `mantlehires.xyz`
- `lineacareers.xyz`
- `ritualtalents.xyz`
- `buildwithritual.xyz`
- `buildwithmina.ink`
- `joinmetis.site`
- `joinwebflow.xyz`
- `inv2boyaa.site`
- `inv2initia.ink`
- `ambercouncil.xyz`
- `boytalents.xyz`
- `joinnillion.xyz`
- `seihires.xyz`
- `bullishtalents.xyz`
- `geoveral.space`
- `lumenorbit.space`
- `terraverro.space`
- `albedorb.space`
- `veriearth.space`
- `swathely.space`
- `nadirva.space`
- `groundvy.space`
- `icagllmbt.space`
- `.fuelcouncil.ink`
- `.mantle2council.xyz`
- `.mantlehires.xyz`
- `.lineacareers.xyz`
- `.ritualtalents.xyz`
- `.buildwithritual.xyz`
- `.buildwithmina.ink`
- `.joinmetis.site`
- `.joinwebflow.xyz`
- `.inv2boyaa.site`
- `.inv2initia.ink`
- `.ambercouncil.xyz`
- `.boytalents.xyz`
- `.joinnillion.xyz`
- `.seihires.xyz`
- `.bullishtalents.xyz`
- `.geoveral.space`
- `.lumenorbit.space`
- `.terraverro.space`
- `.albedorb.space`
- `.veriearth.space`
- `.swathely.space`
- `.nadirva.space`
- `.groundvy.space`
- `.icagllmbt.space`

## process_creation.yml — Trigram Campaign - ClickFix Dropper Script Execution

**CommandLine:**
- `v.cmd`
- `verify_w`
- `install_guard.js`

**Image:**
- `\verify_w`
- `\v.cmd`

## process_creation_unix.yml — Trigram Campaign - ClickFix Dropper Script Execution (Unix)

**CommandLine:**
- `verify_m`
- `install_guard.js`

## proxy.yml — Trigram Campaign - HTTP Requests to Operator Back Office Infrastructure

**c-ip:**
- `170.205.30.27`
- `193.160.32.10`

**c-uri:**
- `/up-indexings/tasks`

**dst_domain:**
- `gitlab.com`

## Sources

- https://www.stormshield.com/news/cti-trigram-campaign/
- https://thehackernews.com/2026/11/trigram-campaign-impersonates-about-50.html
- https://securityonline.info/trigram-campaign-north-korea-clickfix
- https://osintsights.com/trigram-campaign-targets-ai-blockchain-devs-with-infostealers
