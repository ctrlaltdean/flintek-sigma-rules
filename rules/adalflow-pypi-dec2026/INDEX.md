# adalflow-pypi-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — AdalFlow PyPI Backdoor - C2 Domain Resolution

**query:**
- `holy-band-7e3d.absolutelynotmalwaresite.workers.dev`
- `muddy-hat-d7ca.absolutelynotmalwaresite.workers.dev`
- `actlynotmalwaresite.ddns.net`
- `.absolutelynotmalwaresite.workers.dev`
- `.actlynotmalwaresite.ddns.net`

## file_event_hashes.yml — AdalFlow PyPI Backdoor - Malicious Package File Hashes

**Hashes:**
- `d6f8f40b74b74a3a1f79d7e69b073b9a7b93ba6992654eb495be37b8ca623459`
- `c8aa713d8ed6d62a348cfdee0800e17cc0ac6139023fba71f029984740cfd607`
- `a6e808705b8fda8c9761e93d6f39deba1a48efe9322a1f880a61d932f047cbc0`
- `733f53396d443feeb6dd3e9894e1b69127490308448d1a94b3172222b38e3423`
- `037fb3535493f7af67ae90c93f925c37b1cf0675c5d8a83275c06041ddf3b373`
- `e741f5c0f7e39eeefda1868d11c3aee2d9cc526a60deac9a8f0f994f390c46d5`
- `d4d8c96722fb21ad52493f00de72d34d1c7ddb7fb038b2db46b348f5fd706f66`
- `5bb5fe6438f3e442238ba49c6f26469e84d9017f9532efbdfb5d9d51a0ff15e3`
- `b3a4637f448b0077ae046151b4ca04f357172934af130d6d0270e41e4227d9e8`
- `ef720a878bcbf9177cceebb03bf4cb62eb5f3fb81bdbaf6f6b9873f45a5c6a97`
- `3dd57b68be0b9ebbe40fa33d6e5ef58e6f9f4b1b6bef1c393b67b1681ae8b86f`
- `5779479c25df1d9df1cf087653b91d9534cf4c7d19c07716a36abb2aeb73aa31`
- `9e98af6c07e84a29336b8ae688988b9cce2ee18aa78b7a06b28bb5b3c4b47bb1`
- `755a7166d3993e6ce55b4ae15f5c4dcaa8702434a56bf83571d13d8dcfe69de1`
- `3d76096b599e24f5dd962f569c90ebdebeabe6707a333f546990ce0767850343`
- `e2686a2c705be806770f1d4821750c131e8523634c1644b27d587c1529b6e220`
- `febb81a26efae24a6b66b7c389f6479a6a93e7fa995ac26ff296b220964e4ab5`
- `0d64e2c0bc2b30d4533ea45d4accc16829e8260df9c8e004bbf10828a34f2321`
- `e422be9818c80b8f69e8688dbde64dad5196017e33a9e42991dad6baedccbb17`

## file_event_persistence.yml — AdalFlow PyPI Backdoor - Persistence Artifacts

**TargetFilename:**
- `/.cache/.adl/`
- `/zzzz_adlrt.pth`
- `/_adlrt.py`
- `/etc/systemd/system/dbus-session-helper.service`
- `/etc/cron.d/dbus-session-helper`
- `/usr/lib/adl/`
- `/usr/share/doc/libpam-runtime/.adl/`
- `/tmp/.c`
- `\adl_windows-amd64.exe`
- `\adl_windows-arm64.exe`
- `\adl_windows-386.exe`

## proxy_requests.yml — AdalFlow PyPI Backdoor - C2 HTTP Request Pattern

**c-uri:**
- `^https?://([a-z0-9-]+\.)?(holy-band-7e3d\.absolutelynotmalwaresite\.workers\.dev|muddy-hat-d7ca\.absolutelynotmalwaresite\.workers\.dev|actlynotmalwaresite\.ddns\.net)(:[0-9]+)?/`
- `^https?://([a-z0-9-]+\.)?pypi\.org/pypi/adalflow-(runtime|common)/json`

## Sources

- https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack
- https://osv.dev/vulnerability/MAL-2026-22343
- https://ioc.socradar.io/reports/adalflow-pypi-package-compromised-in-supply-chain-attack-targeting-developer-credentials-89c21704c520
- https://corgea.com/research/adalflow-pypi-compromise-credential-stealer-december-2026
