# stormbamboo-nepal-tibet-flood-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — StormBamboo Nepal-Tibet Flood Phishing - Confirmed C2/Delivery DNS Lookup

**query:**
- `blog.tibetanmonasteries.com`
- `file.tibetanmonasteries.com`
- `tibetanmonasteries.com`
- `cloudshare.sbs`
- `tibet-library.shop`
- `lantern.it.com`
- `.tibetanmonasteries.com`
- `.cloudshare.sbs`
- `.tibet-library.shop`
- `.lantern.it.com`

## dns_queries_related.yml — StormBamboo Nepal-Tibet Flood Phishing - Related Attributed Domains (Lower Confidence)

**query:**
- `ngawang-gaden.blog`
- `www.ngawang-gaden.blog`
- `prosperousera.com`
- `dorje-shugden.com`
- `tibethumanrights.com`
- `chromehearts.live`
- `niccenter.net`
- `my-privostore.xyz`
- `tibetanbuddhismindia.org`
- `.ngawang-gaden.blog`
- `.prosperousera.com`
- `.dorje-shugden.com`
- `.tibethumanrights.com`
- `.chromehearts.live`
- `.niccenter.net`
- `.my-privostore.xyz`
- `.tibetanbuddhismindia.org`

## filehash.yml — StormBamboo Nepal-Tibet Flood Phishing - HEADACHE/SLIVER File Hash Match

**Hashes:**
- `2DE6314CFCEE03ADADDA4CCF2DBDA18B8770E679019A84018DCB3DAAA726DF7E`
- `380B87F8D7E457734B55B2D855355EB720B143E5AE489D64FA40EE15A177A47F`
- `5ADD737BF1CCFB3C2C44B866FDF00804EDF831D3BA6E95E1E0D75993D597D897`
- `D1616108289CDEE7AA306F2EEC5C3D443A277D793ABD16776C539F9AAEB08D8B`
- `8D6E11A67E154DBB6CB726879856094B150B01E8EB55BF5BD8BDD3A2B01ED703`
- `C6C58005C9C4652A56DE670C1239C919E58C759E26245BA86A044A5E9F5F911F`

## network_connection.yml — StormBamboo Nepal-Tibet Flood Phishing - VSHELL/NIMPLANT/HEADACHE C2 IP Connection

**DestinationIp:**
- `92.38.178.53`
- `13.215.177.53`
- `38.180.190.94`
- `172.245.118.81`

## proxy_requests.yml — StormBamboo Nepal-Tibet Flood Phishing - Malicious Delivery Path Request

**c-uri:**
- `hr.aiimsraipur.edu.in`
- `Information%20on%20the%20deceased.tar.gz`
- `img/Application%20Form.zip`
- `doca.gov.in`
- `Reimbursement%20Plan.zip`
- `file/Itinerary`
- `nird.gov.in`
- `SMS/PDF/Application%20Form.zip`
- `file/Application%20Form.zip`
- `oorja.bsnl.in`
- `tmp/Billing%20Information.zip`
- `cdn.jazenetworks.com`
- `Billing%20Information.zip`
- `Application%20Form.zip`
- `www.aiimsraipur.edu.in`
- `upload/AIIMS_Raipur.zip`
- `vizagcitypolice.gov.in`
- `file/Case%20Details.zip`
- `agaeapts.gov.in`
- `Downloads/Sponsorship%20Details.zip`
- `it.dalailama.com`
- `cpresources/application%20form.zip`
- `2009_Italy/Application-Form.zip`
- `cdn.cloudshare.sbs`
- `dsfds=15559`
- `adjust_static_windows.js`

## Sources

- https://www.volexity.com/blog/2026/12/10/stormbamboo-exploits-a-disaster-in-nepal-for-targeted-spear-phishing/
- https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html
- https://github.com/volexity/threat-intel/blob/main/2026/2026-12-10%20StormBamboo/iocs.csv
