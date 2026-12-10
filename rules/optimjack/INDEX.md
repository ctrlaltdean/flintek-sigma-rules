# optimjack — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — OPTIMJACK Optimizely Supply Chain - Malicious Domain DNS Query

**query:**
- `1688360.cc`
- `webshell.lol`
- `linkforge.cc`
- `l7bcsnwc7nzr3uo.icu`
- `5vobauua3ojpklx.icu`
- `p55abnw2pnsz0bo.icu`
- `je4ft3gn8vxudum.icu`
- `eil786npto9u5bq.icu`
- `1y69gy2mdzaltz1.icu`
- `gm38duxoihbmy5o.icu`
- `q1ls1ho9x7wsxlu.icu`
- `ios-hack.icu`
- `.1688360.cc`
- `.webshell.lol`
- `.linkforge.cc`
- `.l7bcsnwc7nzr3uo.icu`
- `.5vobauua3ojpklx.icu`
- `.p55abnw2pnsz0bo.icu`
- `.je4ft3gn8vxudum.icu`
- `.eil786npto9u5bq.icu`
- `.1y69gy2mdzaltz1.icu`
- `.gm38duxoihbmy5o.icu`
- `.q1ls1ho9x7wsxlu.icu`
- `.ios-hack.icu`

## filehash.yml — OPTIMJACK Optimizely Malicious Script Hash - File/Process Match

**Hashes:**
- `617df364120adc47fb4f55dcc0c69a9b6c9e108a92c60bc2b64a266254ab02f3`
- `814a963c0da480e2449d9b6664480156e1cd6d731014117401bf635badec3a0f`
- `f7b84b9a94f749f8ced3f0112d0a66894e8bbc3b4aa5592021d1b8976a9bad40`
- `2f69879f1c5bdfe9c075ef67ddb6405afe992aff89dcf42863567f83237d3ba6`

## network.yml — OPTIMJACK Optimizely Supply Chain - C2 Network Connection

**DestinationIp:**
- `136.113.106.136`
- `34.96.213.201`
- `34.87.36.58`

## proxy.yml — OPTIMJACK Optimizely Supply Chain - Malicious Proxy/Web Request

**c-uri:**
- `1688360.cc`
- `webshell.lol`
- `//1688360.cc/`
- `.1688360.cc/`
- `//webshell.lol/`
- `.webshell.lol/`

**c-uri-stem:**
- `/track.js`
- `/hit.php`
- `/card.php`
- `/html2canvas.min.js`
- `/boot.js`
- `/JIUJIU888/`
- `/A8/a.html`

## Sources

- https://blog.report-uri.com/worlds-largest-brands-infected-with-malware-via-optimizely/
- https://thecybersecguru.com/news/optimizely-supply-chain-attack-optimjack/
- https://www.cynet.com/blog/optimjack-malicious-web-injection-across-cnn-zoom-salesforce-fox-and-more/
- https://www.stepsecurity.io/blog/optimjack-optimizely-hosted-scripts-crypto-clipper-card-skimmer
