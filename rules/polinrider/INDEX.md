# polinrider — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — PolinRider Worm - Fake Recruiter and Loader Download Domain Query

**query:**
- `accurasofthire.com`
- `huntrole.org`
- `huntrole.com`
- `.accurasofthire.com`
- `.huntrole.org`
- `.huntrole.com`
- `vscode-settings-bootstrap.vercel.app`
- `vscode-settings-config.vercel.app`
- `vscode-bootstrapper.vercel.app`
- `vscode-load-config.vercel.app`
- `default-configuration.vercel.app`
- `260120.vercel.app`

## file_event.yml — PolinRider Worm - Persistence and Fake Camera Driver File Artifacts

**TargetFilename:**
- `\.npm-ws-runner.js`
- `\.npm-ws.json`
- `\.npm-ws.pid`
- `.inz.cjs`
- `.inz.orig`
- `\temp_auto_push.bat`
- `\temp_interactive_push.bat`
- `\branch_structure.json`
- `\CameraDriverUpdate.msi`
- `\CameraDriverUpdate-mac.zip`
- `\CameraDriverUpdate.deb`

## filehash.yml — PolinRider Worm - Known Malicious File Hash

**Hashes:**
- `45f1e5c405d1253b0014a17619581d31e1b94fdca8733519d84b9795a460f53a`
- `adf94e02b0dea9efbf0c02c522fd39d7b833adc41067e747c3eb0843e36a1f91`
- `b02a81974810532fff8f76903e09b20431857bfaff00f2473421f4a4fb8162b5`
- `3ae470cabb9412bf5f0e64e1f71b458e14eb10b19070845597d5b8230b27d552`
- `1a21bad1df69b51efebfd2fae849ac27722b0dfac7b1cb459cf81d38b36f9705`
- `3bf784a4857b20260a15f317d4b2534c3823ff9d5b13fe44e135676b11d43ebb`
- `8252068e04cad13c326fb7b833c4db8f45522a52984b7315c089b8b914babce1`
- `9e842de8444b8513cd93e654c913297e1a84237a21a52d511c12a96a824f44a5`
- `26761cc3bc24fde4aaf89fc0fc3cf8fbfb7bfb5e4961e85cf3c9f9e7732174bd`

## network_connection.yml — PolinRider Worm - C2 Server IP Connection

**DestinationIp:**
- `95.135.181.84`
- `95.135.181.151`
- `95.135.181.25`
- `111.90.143.39`
- `103.179.143.219`
- `103.179.142.155`
- `23.27.13.72`
- `193.247.144.38`
- `91.218.183.174`
- `45.137.198.133`
- `198.105.127.210`
- `166.88.134.75`
- `181.214.149.147`
- `181.214.149.148`
- `166.88.73.46`
- `23.27.13.135`
- `166.88.134.62`
- `23.27.20.187`
- `23.27.22.119`
- `23.27.13.43`
- `23.27.202.27`
- `23.27.142.98`

## Sources

- https://threatdefence.com/article/polinrider-north-korea-github-npm-malware-hunting
- https://apiiro.com/blog/polinrider-north-korea-worm-forged-github-commits
