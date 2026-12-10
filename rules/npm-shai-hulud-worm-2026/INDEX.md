# npm-shai-hulud-worm-2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — Shai-Hulud npm Worm - C2/Dead-Drop Domain DNS Query

**query:**
- `npm-cache.com`
- `awqhnjewqjkl.icu`
- `iseekaigogo.com`
- `.npm-cache.com`
- `.awqhnjewqjkl.icu`
- `.iseekaigogo.com`
- `go.getblock.io`
- `eth.llamarpc.com`
- `eth-mainnet.nodereal.io`

## filehash.yml — Shai-Hulud npm Worm - Known Payload/Tarball Hash Match

**Hashes:**
- `031ba872d5a84bfb18115f432811e4b45180346a1bae653f7fd85f918e7bb3a3`
- `df1732f5bfec12e066be44dee02ec8a243e4868d38672c1b1d065359dd735a14`
- `0dc06ecdaa63fe24859cfd955053c23245c536e4733480239d14bebf12688e35`
- `81b543f999f5a9c0fc099808c118aa6332e1d84bd0356cc48178d17af5c4c396`
- `9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc`
- `fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb`
- `54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668`
- `35a672cf34b996b91f3e1c28cbf3a05a37e036e4`
- `686aa40d0fc22c8d569494543a0f891f359f2f99`
- `f525d52ceb966516686b482d3dc0137028cc6a63`
- `843a898ab72793568d77c53ff9282e6ce7c66aea`
- `25a0735d0db7dc40e5d45ce42d9c106067e6a66e184d967cfecfab17c3bcb5ef`
- `b50a00900399ba99fb6ce1fc151519cb99d44320ef2a631f2237e1aea0ad6fec`

## network.yml — Shai-Hulud npm Worm - Cloud Metadata Credential Theft from Node/Bun Process

**DestinationIp:**
- `169.254.169.254`
- `169.254.170.2`

**Image:**
- `\node.exe`
- `/node`
- `\bun.exe`
- `/bun`
- `\npm.cmd`
- `/npm`

## process_creation.yml — Shai-Hulud npm Worm - Bun Runtime Fetch/Exec from npm Install Hook

**CommandLine:**
- `setup.mjs`
- `Math_Symbol.js`
- `math_init.js`
- `oven-sh/bun/releases/download/bun-v1.3.13`
- `/tmp/bun-dl-`
- `/tmp/kitty-`
- `tmp.dpkg_`

## Sources

- https://www.elastic.co/security-labs/shai-hulud-chaindrop-npm-supply-chain
- https://www.stepsecurity.io/blog/tensorlake-npm-compromised-hostage-token-worm
- https://tuxcare.com/blog/npm-attack-tensorlake/
- https://blog.centriole.io/shai-hulud-here-we-go-again
- https://www.wiz.io/blog/keyv-cacheable-npm-packages-hijacked-supply-chain-attack
- https://secure.software/npm/packages/file-entry-cache/malware/11.1.6
- https://safedep.io/blog/redhat-cloud-services-hit-by-mini-shai-hulud-npm-worm
- https://www.stingrai.io/blog/shai-hulud-2026-chaindrop-tensorlake-npm-checklist
- https://slapopotamus.github.io/HuntPack/hunts/KeyvShaiHulud-npm-Worm-Hunt.html
- https://github.com/Cobenian/shai-hulud-detect
