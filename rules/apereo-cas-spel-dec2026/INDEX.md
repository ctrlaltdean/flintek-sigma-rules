# apereo-cas-spel-dec2026 — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## cas_child_process.yml — Apereo CAS LLM-Assisted Campaign - Shell Spawned by CAS Java Process

**ParentImage:**
- `/java`

**ParentCommandLine:**
- `org.apereo.cas`
- `cas-server-webapp`
- `cas.war`

**Image:**
- `/sh`
- `/bash`
- `/ssl_client`
- `/openssl`
- `/python`
- `/python3`

**CommandLine:**
- `root@blackfyre`
- `KANAL-TEST-blackfyre`

## file_event.yml — Apereo CAS LLM-Assisted Campaign - LPE Exploit Artifacts

**TargetFilename:**
- `/tmp/poc`
- `/tmp/poc.log`

**Hashes:**
- `a69d65015a03d12c92875baf311ff000f7937089aeda55165d17fc1208dacc6b`

## network_connection.yml — Apereo CAS LLM-Assisted Campaign - C2 Network Connection

**DestinationIp:**
- `84.75.40.95`

**DestinationPort:**
- `443`
- `8443`
- `8444`

## Sources

- https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
- https://thehackernews.com/2026/12/ai-assisted-hacker-breaches-apereo-cas.html
