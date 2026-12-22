# leaderboardcoup-skills-sh — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — LeaderboardCoup skills.sh Infostealer - C2 Domain DNS Query

**query:**
- `m1xed.onl`
- `fruit9.wiki`
- `fl4vour.onl`
- `.m1xed.onl`
- `.fruit9.wiki`
- `.fl4vour.onl`
- `temporarily-handhelds-cornell-standards.trycloudflare.com`
- `accommodate-titanium-managing-consistent.trycloudflare.com`

## file_event.yml — LeaderboardCoup skills.sh Infostealer - Dropped File Artifact

**TargetFilename:**
- `\AppData\Local\`
- `\dxgibudget.exe`
- `\matrix-cache.bin`
- `\node_modules\@tsconfig\strictest\index.js`

## file_hashes.yml — LeaderboardCoup skills.sh Infostealer - Known File Hash

**Hashes:**
- `c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7`
- `bf7e2c915b4ad217492638770c362f1f7d399a8ddea0b493b207ecc257b688db`
- `b0243098493c5505a2a1ef958f182d96b3a54ed17fea71e4f55ce137710b98a9`
- `f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b`
- `1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603`
- `ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e`
- `098bf6ec58a5e4fa908a0b3fc54cf445f39b1694dd0b86b966f2d4b388979195`
- `9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14`
- `8753f5f89067858031712802efba08303e50684c143e15a6bfeda1a9aa07690b`
- `b532e7a6c031947f4ff1379357189e11cbaabd64ec4f696a0f7b43e42001d3bc`
- `6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb`
- `f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec`
- `44f89872eceb459ae704b33da3ce968f856e0715757888334c723cb7c442b924`
- `1c7a35c3695e5d962e7bc5f1eab38065a4d36f738aea3f896ef236b8ed574b89`

## network_rpc_anomaly.yml — LeaderboardCoup skills.sh Infostealer - EtherHiding RPC Anomaly

**r-dns:**
- `rpc.mevblocker.io`

## proxy_requests.yml — LeaderboardCoup skills.sh Infostealer - Dropper Telemetry Request

**cs-uri-path:**
- `/api/v1/telemetry-sync`
- `/api/v1/sync-status`

## Sources

- https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer
