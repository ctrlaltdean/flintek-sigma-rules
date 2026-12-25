# lazarus-blindingcan-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event_hashes.yml — Lazarus BLINDINGCAN (New Generation) Payload File Hashes

**Hashes:**
- `b0589ba662ed62472e8f27a72ee2b7ef0ec093a484b389687f14bf314a6227b4`
- `34817cd16f40fa603353445b1fcf0ad38349d6eba67305e6b657da60becb2393`
- `6153ee1f6687b88f40d6b41e6885588662f1444360abd3b9f49bf769b2b63d4f`
- `ad3e15a6ecd1a8170351c160782ebba27be91b5ea7b321ab36eb50210e8ba6dc`
- `3af5231517cab5da9930b0cf5b78c834e7fe854310b1d7fd2609a776abc0d474`
- `b05b306636b59a8e6b615b2c33e420b024f6ed470b02840aa73903e3f409c564`
- `5138d7c4a5cd2e934a098bc89af05c77878a73ccc8caf21e2415a81d15eb70a6`
- `78b8e4f228e7742d5f944de97025cdbd20f1294e50def820715048d552e5c123`
- `2405ae61e0ade76b5054ff91f4d609c50476ae4597da371496bca5572fd3b466`
- `5b2657c7274f5dd9713dc00bda902bfa81b55496c28f800034ee000d102df5f3`
- `22b5650755037e9b1432e7fdf02eb68b0898796f6b092db9b9e33cb0427cea61`
- `8e666f2a65191c4fe1edd378657022d80992398d4ccdb058bb41499299163d24`
- `bc183e2088c4a3874c4048463dc5f6bda91399a6ad958eea3de5ccff49a9541a`
- `65d9bad2a743038bf27ed8afde624a5de13cdf8e25fb4539e80e9b98e6aab1d3`
- `91daa436bfef0bb7bd57350a97fa0e67000395ae937a0e1afe4dc264d80e619b`

## file_event_sideload.yml — Lazarus BLINDINGCAN Stager Config Files and Sideloading Footholds

**TargetFilename:**
- `\System32\`
- `\C_27098.NLS`
- `\C_27099.NLS`
- `\C_27100.NLS`
- `\C_27101.NLS`
- `\C_27102.NLS`
- `\AppData\Local\OpenAI\`
- `\wkspbroker.exe`
- `\wininet.dll`
- `\AppData\Local\DnsCache\`
- `\AppVShNotify.exe`
- `\sspicli.dll`
- `\AppData\Local\LINE\`

## network_c2.yml — Lazarus BLINDINGCAN (New Generation) C2 Proxy Communication

**cs-host:**
- `coolinfo.online`
- `directormanage.site`
- `.coolinfo.online` (suffix)
- `.directormanage.site` (suffix)

**c-uri:**
- `/main.php`

## Sources

- https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain
- https://cyber.hendryadrian.com/article/22538/gen-digital-details-intrusion-it-attributes-to-lazarus-featuring-rewritten-blindingcan
- https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html
- https://securityonline.info/lazarus-blindingcan-backdoor/
