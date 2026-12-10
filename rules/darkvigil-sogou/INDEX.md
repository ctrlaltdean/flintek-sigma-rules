# darkvigil-sogou — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — SlippyNunchucks DarkVigil - Malicious DNS Query (Sogou Hijack)

**query:**
- `sogou-cdn.com`
- `dev.soft-png-cdn.com`
- `blog.wangmengfun.top`
- `update.mssproxy.net`
- `img.fusfun.top`
- `.sogou-cdn.com`
- `.dev.soft-png-cdn.com`
- `.blog.wangmengfun.top`
- `.update.mssproxy.net`
- `.img.fusfun.top`

## filehash.yml — SlippyNunchucks DarkVigil Implant - Known File Hash Match

**Hashes:**
- `7e628dd33aa09877bdda13606de11978743d09e0a3ea4a51dbd7cbd4b0ae8fb6`
- `fa9e3d0112fede8d31bbf759979fde3f9db48576c69e0e8ed4b5d6f9323fcec8`
- `8a60a8e90e1f5f08f28fe5a6dd57bd686c20dc23`
- `3e16ba611782af6e45576d390488d28fd676bade`

**TargetFilename:**
- `\libcef.dll`
- `\Microsoft.VisualStudio.HostingProcess.Utilities.Sync.dll`

## network.yml — SlippyNunchucks DarkVigil - C2/Staging Network Connection (Sogou Hijack)

**DestinationIp:**
- `47.86.15.162`
- `47.236.254.159`
- `47.237.122.175`
- `47.239.250.102`

## proxy.yml — SlippyNunchucks DarkVigil - Sogou Brand-Promotion Config Request Over Plain HTTP

**c-uri:**
- `getBrandScd.php`

## Sources

- https://www.welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware/
- https://github.com/eset/malware-ioc/tree/master/slippynunchucks
- https://thehackernews.com/2026/11/china-aligned-hackers-hijack-sogou.html
- https://infrastack.ai/live/CVE-2026-120422
