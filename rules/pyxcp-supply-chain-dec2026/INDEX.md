# pyxcp-supply-chain-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — pyxcp Supply Chain - Malicious deployreport.io DNS Query

**query:**
- `deployreport.io`
- `dl.deployreport.io`
- `ex.deployreport.io`
- `.deployreport.io`

## file_event_artifacts.yml — pyxcp Supply Chain - Dropped Payload File Artifact

**TargetFilename:**
- `/tmp/pyxcp-tcg.bin`
- `\pyxcp-tcg.exe`

## file_event_hashes_ucx.yml — pyxcp Supply Chain - UCX Loader Binary Hash Match (Single-Source)

**Hashes:**
- `acebd909a7cdc6d7de86522ba34866af2c2d45c2b99d87bec9bee9205192b002`
- `a8d400fce073cf570b3224f672fcbded5f9204547fe6e2b70fd2f14f5a820f04`

## process_creation_masquerade.yml — pyxcp Supply Chain - Masqueraded python3-config Process from Python Parent

**CommandLine:**
- `(?i)^python3-config(\s|$)`

**Image:**
- `/python3-config`
- `\python3-config`

## proxy_browser_injection_singlesource.yml — pyxcp Related Campaign - Injected Browser Loader Endpoint (Single-Source)

**c-uri:**
- `/ki9ao4wpdn/api`

## proxy_requests.yml — pyxcp Supply Chain - C2 Downloader HTTP Request Path

**c-uri:**
- `/updates/linux64/latest`
- `/updates/win64/latest`

## Sources

- https://www.socket.dev/blog/pyxcp-compromise
- https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/
- https://github.com/advisories/GHSA-gqqj-m359-r25p
- https://github.com/christoph2/pyxcp/issues/351
- https://github.com/christoph2/pyxcp/issues/353
