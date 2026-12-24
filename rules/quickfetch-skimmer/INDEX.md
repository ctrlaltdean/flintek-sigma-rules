# quickfetch-skimmer — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

**Not represented in any rule file:** the shared RSA public key fingerprint
(SHA-256 of DER encoding) used across nearly all confirmed QuickFetch
skimmer instances:
`789dbf42834d7ec7a8a103be4e59830778ec925cebafdb5e911ee067634466b3`
(verified exactly 64 hex characters - length is valid). This is Sansec's
single strongest confirmed indicator, but it has no Sigma-matchable log
surface here: the skimmer payload is never written to disk (memory-only,
delivered over WebRTC), so there is no file/process event to hash-match
against. See the vault note for full detail and recommended handling
(e.g. malware-analysis/TLS-fingerprint tooling, not log-based detection).

## ccrtc_toolkit.yml — CcrtcClient Toolkit - Possible QuickFetch-Related Payment Skimmer Infra

**query:**
- `donorprefect.net`
- `rn6lfa.pages.dev`
- `pl7kqp.pages.dev`
- `gagacapp.workers.dev`
- `dangelokirlin800931-e84.workers.dev`
- `peluunari.workers.dev`
- `gougoujiatu-404.workers.dev`
- `meroovano.workers.dev`
- `bubuneeko.workers.dev`
- `riribeeaar.workers.dev`
- `riripuufff.workers.dev`
- `nonoviraa.workers.dev`
- `naroofexo.workers.dev`
- `yoyonarii.workers.dev`
- `shannon-swift.workers.dev`
- `.donorprefect.net`

## dns_queries.yml — QuickFetch Supply Chain Skimmer - Confirmed C2/Loader Domain DNS Query

**query:**
- `gop4y.xyz`
- `gfhiko.xyz`
- `amoneg.com`
- `anthorpic.workers.dev`
- `sentry-34c.workers.dev`
- `northbridgeads.com`
- `bigbullmarketing.com`
- `selusogrowh.com`
- `hgnklghtu.top`
- `libgyjka.top`
- `liveghotbfg.top`
- `.gop4y.xyz`
- `.gfhiko.xyz`
- `.amoneg.com`
- `.anthorpic.workers.dev`
- `.sentry-34c.workers.dev`
- `.northbridgeads.com`
- `.bigbullmarketing.com`
- `.selusogrowh.com`
- `.hgnklghtu.top`
- `.libgyjka.top`
- `.liveghotbfg.top`
- `americantourister-static.s3.amazonaws.com`
- `arrosna-static.s3.amazonaws.com`
- `casadelaudio-static.s3.amazonaws.com`
- `fwrd-static.s3.amazonaws.com`
- `lascanas-static.s3.amazonaws.com`
- `omegaxl-static.s3.amazonaws.com`
- `penns-static.s3.amazonaws.com`
- `samsonite-static.s3.amazonaws.com`
- `userway-static.s3.amazonaws.com`

## dns_queries.yml — QuickFetch Supply Chain Skimmer - Batch-Registered Loader Domain DNS Query

**query:**
- `balrim.com`
- `bofagu.com`
- `cepeje.com`
- `cuxjib.com`
- `dadeno.com`
- `debubo.com`
- `detuwi.com`
- `dovuwu.com`
- `dowoji.com`
- `feheto.com`
- `fizqor.com`
- `fogeri.com`
- `fozite.com`
- `fupitu.com`
- `fuporo.com`
- `gamnas.com`
- `gazucu.com`
- `gehedo.com`
- `gilisu.com`
- `gizade.com`
- `gufitu.com`
- `hekogu.com`
- `hiwifu.com`
- `hoguvi.com`
- `huhava.com`
- `jadoje.com`
- `jakeve.com`
- `jehowo.com`
- `jesumu.com`
- `jevafe.com`
- `jexqiv.com`
- `jifupe.com`
- `jihiha.com`
- `jipavu.com`
- `jqxvaz.com`
- `jqzwex.com`
- `jvzxoq.com`
- `jzvqex.com`
- `kumrek.com`
- `lahgev.com`
- `latket.com`
- `mankev.com`
- `megudu.com`
- `nakuwu.com`
- `ninzov.com`
- `nipuli.com`
- `numumo.com`
- `nuvuki.com`
- `penkoc.com`
- `piwimi.com`
- `puhomu.com`
- `qevzum.com`
- `qirxul.com`
- `qjvuxi.com`
- `qvzxen.com`
- `qwxjol.com`
- `qxwvri.com`
- `qzmxui.com`
- `qzxjiv.com`
- `qzxvra.com`
- `rafuhu.com`
- `ratyat.com`
- `rimefo.com`
- `rojuso.com`
- `rudeve.com`
- `rugeja.com`
- `silubo.com`
- `sisipe.com`
- `sohetw.com`
- `sugage.com`
- `sutevu.com`
- `taruke.com`
- `tasebe.com`
- `tasore.com`
- `topadi.com`
- `tupegu.com`
- `vafehi.com`
- `varece.com`
- `viwefu.com`
- `vjxqor.com`
- `vonuti.com`
- `vugoju.com`
- `vuhiwu.com`
- `vuvemo.com`
- `vuzqak.com`
- `vzqxim.com`
- `wexzup.com`
- `wivevi.com`
- `woriha.com`
- `woshib.com`
- `wqxzom.com`
- `wusefa.com`
- `wvxqaz.com`
- `wxqzav.com`
- `wzqvix.com`
- `xjvqur.com`
- `xjzqev.com`
- `xojqer.com`
- `xqjvuz.com`
- `xqzmir.com`
- `xvqnuz.com`
- `xvqzui.com`
- `xzwqen.com`
- `yegeca.com`
- `yomvul.com`
- `yovqem.com`
- `yuklac.com`
- `zafqom.com`
- `zjxqav.com`
- `zjxwqa.com`
- `zqjxun.com`
- `zqvjom.com`
- `zqwvex.com`
- `zvxqur.com`

## network_connection.yml — QuickFetch Supply Chain Skimmer - C2 Network Connection

**DestinationIp:**
- `104.234.172.128`
- `204.194.50.215`
- `166.0.25.163`

## proxy_requests.yml — QuickFetch Supply Chain Skimmer - C2 Exfil Path on Known Host

(Note: this rule requires BOTH a host match AND a path match - see the gate
condition in the .yml. The `cs-host` field list is the same C2/loader domain
set as dns_queries.yml's first rule; the auto-extractor script did not pick
up the `cs-host` field name, so it is listed here manually for completeness.)

**cs-host (gate, same domains as dns_queries.yml's confirmed C2/loader set):**
- `gop4y.xyz`, `gfhiko.xyz`, `amoneg.com`, `anthorpic.workers.dev`,
  `sentry-34c.workers.dev`, `northbridgeads.com`, `bigbullmarketing.com`,
  `selusogrowh.com`, `hgnklghtu.top`, `libgyjka.top`, `liveghotbfg.top`
  (plus `.`-prefixed subdomain matches of each)

**cs-uri-stem:**
- `/pay/gateway/oob`
- `/pay/gateway/api`
- `/_cf/ice`
- `/_cf/rel`

## seatengine_skimmer.yml — SeatEngine Skimmer - Related but Distinct from QuickFetch Cluster

**query:**
- `heliumcomedy.site`
- `heliumcomedy.heliumcomedy.site`
- `.heliumcomedy.site`

## Sources

- https://sansec.io/research/quickfetch-supply-chain-attacks
- https://www.bleepingcomputer.com/news/security/digicert-barnes-and-noble-sites-compromised-to-steal-credit-cards/
