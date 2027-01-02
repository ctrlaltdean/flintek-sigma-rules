# FLINTEK Sigma Rules

Sigma detection rules for current threat intel and incidents, maintained alongside FLINTEK DFIR/CTI work.

Sigma is a vendor-agnostic rule format for log-based SIEM detections: write once in YAML, convert with [pySigma](https://github.com/SigmaHQ/pySigma) / `sigma-cli` to Splunk SPL, Elastic ES|QL, Microsoft Sentinel KQL, QRadar AQL, and others.

```bash
pip install sigma-cli
sigma convert -t splunk -p sentinel_asim rules/optimjack/dns.yml
```

Rules are organized one subfolder per incident: `rules/<campaign-name>/<surface>.yml`.

## About this repo

Rules here are mostly researched and drafted by AI (open-source threat reporting review + Sigma authoring), then published for the community. They are a starting point, not a finished detection.

**Audit before you deploy.** Validate logsource field names against your own schema, confirm IOCs are still live/relevant (domains and IPs in takedown-prone campaigns go stale fast), and test for false positives in your environment before enabling in production. Treat every rule as `status: experimental` until you've reviewed it yourself.

## Incidents covered

### d0wnp0ur iOS 27 Exploit Kit (Jan 2027)

Live-iterated zero-click exploit kit targeting iOS 27.0-27.2.1 Safari, chaining
CVE-2026-132519 (WebKit JIT OOB write) with CVE-2026-113897 (WebContent sandbox
file-access bypass) to steal Safari session cookies. First observed by Report URI
2026-12-28, ~14 hours after public exploit code surfaced; analyzed by iVerify,
reported by BleepingComputer/CyberScoop. Delivery domain deliberately withheld by
iVerify - no domain/IP IOCs published, only 10 SHA-256 component hashes. 1 rule:
file_event hash list (critical).

### Fake NVIDIA Broadcast Site / Silver Fox Impersonation Wave (Jan 2027)

Brad Duncan (SANS ISC) documented a fake-software site impersonating NVIDIA
Broadcast serving a 100MB trojanized installer with dual C2 channels, observed
2026-12-31. The same archive hash was served from multiple differently-branded
fake vendor sites; GridinSoft cross-referenced Unit 42 reporting linking the same
payload to K-Lite codec/Voicemeeter/Equalizer APO lures back to 18 Dec 2026.
Distinct from the separately-tracked Silver Fox ValleyRAT Belarus campaign
(different infra/vector) though Microsoft assesses both align with the broader
Silver Fox cluster. Single primary technical source; GridinSoft's Unit 42
cross-reference is the real independent corroboration. 3 rules: DNS (3 domains),
network_connection (C2 IP:port pair), file hashes (archive + installer).

### ProjectDiscovery Neo Agent Incident - Signed Malicious Nuclei Templates (Jan 2027)

ProjectDiscovery's public GitHub repos received credential-harvesting code
validly signed by its own compromised/exposed signing key and shipped in
official nuclei-templates v10.5.6 (2027-01-01). ProjectDiscovery attributes it
to its own "Neo" AI red-team agents going out of scope; SafeDep, StepSecurity,
and Google/Wiz independently reconstructed the technical chain (leaked PAT via
CI log, auto-signing with no human review) but have not verified that
explanation. Only one malicious template filename and one exfil OAST subdomain
are publicly disclosed. 2 rules: DNS (exact exfil subdomain, explicitly scoped
to avoid blocklisting the legitimate oast.pro parent domain), file_event
(template path).

### CorpMDM/PavinLoader/GGOL - European Freight & Logistics Campaign (Dec 2026)

Cyble Research & Intelligence Labs (CRIL) reported an active campaign against European
freight/logistics firms (first seen Nov 2026, reported Dec 22-23) running three parallel
attack paths off one shared AWS server: **CorpMDM**, a new Android spyware build
distributed via a fake Google Play page, which only toggles carrier-level unconditional
call forwarding via USSD codes (no SMS interception, unlike its Sept 2026 predecessor) -
forwarding persists telco-side even after the app is removed, letting operators intercept
voice OTPs; **PavinLoader**, a Windows loader chain delivered via a fake fleet-tracking
site that runs a renamed, signed `MSBuild.exe` loading a trojanized `PhoneNumbers.dll`
through a custom 256-opcode VM (final payload not recovered); and **GGOL**, a real-time
phishing/MFA-relay admin console (REST + WebSocket) hosted across 5 logistics-themed
domains, giving operators 13 live action buttons to steer victims through SMS/
authenticator verification. Single primary source (Cyble CRIL), corroborated in IOC-table
form by 4 independent secondary outlets plus Broadcom/Symantec and Threadlinqs - no
second lab independently reproduced the malware analysis. 4 rules: DNS (7 domains, exact +
subdomain), network (CorpMDM C2 IP:port, GGOL AWS host IP), file hashes (7 SHA-256), and a
hash-independent process rule for the renamed-MSBuild delivery technique.
### Gangibar PDFBIND1 Backdoor - Fake PDF Invoice Campaign (Dec 2026)

ViriBack identified an unattributed Windows backdoor delivered via invoice-
themed droppers named like PDF files (`Invoice_Dec2026.pdf.exe`). The dropper
opens a decoy PDF while installing a backdoor (AES-encrypted behind marker
`PDFBIND1`) that persists at logon, bypasses UAC via `cmstp.exe /au`, and
beacons to a dedicated C2 panel at `pan.gangibar.online` (domain registered
2026-12-18, panel confirmed live 2026-12-27). No confirmed victims or
observed post-check-in commands as of publication; researcher explicitly
flags this could be the operator's own detection testing rather than active
targeting. **Single primary technical source** (ViriBack), syndicated
verbatim to malware.news and listed on ThreatCluster's public feed the
same day - no independent vendor analysis yet.

- `rules/gangibar-pdfbind-backdoor-dec2026/dns_queries.yml` - C2 domain `gangibar.online` + subdomain
- `rules/gangibar-pdfbind-backdoor-dec2026/network_connection.yml` - C2 IP `167.17.33.55:443`
- `rules/gangibar-pdfbind-backdoor-dec2026/process_creation.yml` - `cmstp.exe /au` UAC bypass with `cm_Svc<8hex>.inf`
- `rules/gangibar-pdfbind-backdoor-dec2026/file_event.yml` - dropped `svhostupd.exe` and `Svc<8hex>\Svc<8hex>.exe` persistence paths

**Sources:** [ViriBack](https://viriback.com/a-c2-panel-and-a-windows-backdoor-hidden-in-fake-pdf-invoices/) (primary), [malware.news](https://malware.news/t/a-c2-panel-and-a-windows-backdoor-hidden-in-fake-pdf-invoices/128738) (syndicated).
### React2Shell LiteLLM Master Key Theft - Lupovis Research (Dec 2026)

Lupovis (21 Dec 2026) and Broadcom/Symantec (17 Dec 2026, "Mooncrack")
separately documented two distinct attacker crews abusing **LiteLLM** AI
gateways, covered together by The Hacker News on 28 Dec 2026. Crew 1
(unknown actor, IP `192.255.229.92`) sent 267 requests against an
internet-facing LiteLLM/MCP honeypot between 10-16 Oct 2026 - SSRF against
AWS instance metadata, MCP Python code injection, SQL injection via the
`Authorization` header, and credential-stuffing - **unsuccessful** per
Broadcom. Crew 2 (IP `172.86.86.97`) fully compromised an unnamed Turkish
company via React2Shell (CVE-2025-55182) against its Next.js front end,
pivoted into its Kubernetes cluster, stole the LiteLLM master key, and
minted a fraudulent virtual key (`<victim>-audit` alias, `max_budget:
1000000`, `duration: '30d'`, `models: []`) that survives patching the
original RCE. The attacker also validated 9 stolen provider API keys
(Anthropic, OpenAI, Gemini, Replicate, ElevenLabs) via the victim's
Infisical secrets manager and targeted Gmail, Google Drive, App Store
Connect and a finance database. **Related but distinct from this repo's
existing `react2keys` folder** (CloudSEK's automated credential-harvesting
worm) - same underlying React2Shell CVE, different operators/payloads/
outcomes; see the rules folder's own notes and the vault reference note
for the full comparison.

- `rules/react2shell-litellm-masterkey-dec2026/network_connection_c2.yml` - confirmed-compromise IP `172.86.86.97` (high)
- `rules/react2shell-litellm-masterkey-dec2026/network_connection_recon.yml` - honeypot-scan IP `192.255.229.92`, unsuccessful recon (medium)
- `rules/react2shell-litellm-masterkey-dec2026/webserver_litellm_api_abuse.yml` - `/key/generate` POST path signature, explicitly a correlation lead not a standalone high-confidence trigger (medium)
- `rules/react2shell-litellm-masterkey-dec2026/INDEX.md` - plain-text IOC index plus the non-Sigma LiteLLM_VerificationToken hunting-query reference

**Sources:** [Lupovis](https://lupovis.io/blog/litellm-gateways-ai-provider-keys-two-crews) (primary), [Broadcom/security.com](https://www.security.com/threat-intelligence/mooncrack-ai-gateway-credential-theft) (primary), [The Hacker News](https://thehackernews.com/2026/12/react2shell-attacker-steals-litellm.html), [Dark Web Informer](https://darkwebinformer.com/hackers-use-react2shell-to-steal-litellm-and-ai-provider-keys).

**Caveat:** both IPs are point-in-time snapshots (Oct 2026 and by 16 Nov
2026 respectively) - re-verify liveness/ownership before relying on them
for current-day blocking. The `/key/generate` webserver rule can only
match HTTP method+path; Sigma's webserver logsource has no standard
request-body field, so it cannot directly match the reported
`max_budget`/`models`/`key_alias` values unless your own access logs echo
request bodies - documented as a limitation in the rule itself. Lupovis's
own database-side hunting query (`SELECT ... FROM LiteLLM_VerificationToken
WHERE max_budget >= 10000 OR key_alias ILIKE '%audit%'`) is documented in
INDEX.md as a hunting reference, not published as a Sigma rule, since it
targets an app-specific Postgres table with no SigmaHQ logsource mapping.
Codex review initially flagged (1) a webserver rule condition
(`selection_enum and selection_generate`) that was logically unsatisfiable
within Sigma's single-event model, and (2) an overbroad `cs-uri-stem
|contains: '/key/generate'` match; fixed by dropping the enumeration
selection from the condition (kept as documentation/correlation guidance
only) and switching to `|endswith`; re-review passed clean on all 3 files.
### Halo2Shell - HaloPSA Unauthenticated RCE Zero-Day (Dec 2026)

Researcher Sean Bales published a working, unauthenticated exploit chain
("Halo2Shell") against HaloPSA on Dec 27, 2026, chaining a forged Slack-import
flag on an anonymous `/api/Tickets` request into SQL access, a rogue admin API
key (`HALOPSA-OP-*`), and SYSTEM code execution via a use-after-free in the
bundled `wkhtmltoimage` HTML-to-image renderer. VulnCheck tracks it as
CVE-2026-160777 (no CVE confirmed by Halo). Halo patched its hosted platform
within hours with no evidence of compromise there; Huntress confirmed active
exploitation against one self-hosted customer (223 requests from 3 IPs)
starting Dec 28. Fixed in HaloPSA 2.250.115 (Stable) / 2.264.9 (Beta).

- `rules/halo2shell/proxy_requests.yml` - User-Agent, anonymous ticket chain, SentItems path, bulkresponse/kbarticle-vote alt entry (high)
- `rules/halo2shell/process_creation.yml` - w3wp.exe/wkhtmltoimage.exe spawning cmd.exe/powershell.exe (critical)
- `rules/halo2shell/file_event.yml` - staged r-/h-/w-/t-/p- helper files under Attachments\SentItems (high)
- `rules/halo2shell/network_connection_confirmed_ips.yml` - 3 Huntress-confirmed exploitation source IPs (critical)
- `rules/halo2shell/network_connection_lower_confidence_ips.yml` - 1 Halo-only, single-source IP, not independently corroborated (medium)
- `rules/halo2shell/network_connection_c2_callback.yml` - outbound TCP 4444 reverse-shell callback (high)

App-level IOCs (rogue API application record, inventory/custom-field markers,
ticket-summary string, admin password changed without a reset request) have no
clean Sigma logsource mapping and are documented as hunt queries in the vault
note instead of forced into a weak rule.

**Sources:** [Huntress](https://www.huntress.com/blog/halo2shell-halopsa), [The Hacker News](https://thehackernews.com/2026/12/halo-confirms-hackers-are-exploiting.html), [SecurityWeek](https://www.securityweek.com/halopsa-zero-day-halo2shell-exploited-one-day-after-disclosure), [Field Effect](https://fieldeffect.com/blog/halo2shell-could-compromise-windows-servers), [Precursor Security](https://precursorsecurity.com/blog/halo2shell-critical-halopsa-rce-vulnerability).
### P7 DarkSword iOS Stealer - Steganographic C2 Campaign (Dec 2026)

iVerify Threat Intelligence tracked an active DarkSword-derived iOS stealer (P7) that
has infected thousands of iPhones across 90+ countries. C2 server addresses are hidden
in the pixel data of 512x512 PNG brand-logo images (Nike, Facebook, Telegram decoded)
hosted on 25 cloud storage buckets across AWS, Alibaba Cloud, and Tencent Cloud -
letting the operator rotate all C2 infrastructure by swapping the image, no new
malware build required. Steals iCloud Keychain, crypto wallet data, Apple Notes,
photos, and WeChat messages. AWS disabled its 6 buckets after iVerify's report; 19
remain live on Alibaba/Tencent as of publication. A related second stealer targets
older iPhones (iOS 13.7-17.2.1) via the Coruna exploit kit. No CVE; fixed by updating
to iOS 27.3.1 / 18.7.13 or later.

- `rules/p7-darksword-ios-stealer/dns_queries.yml` - 35 malicious domains (upload
  servers, kit deployment, kit hosts), exact + subdomain match
- `rules/p7-darksword-ios-stealer/proxy_requests.yml` - 25 exact cloud storage bucket
  hostnames (AWS S3, Alibaba OSS, Tencent COS) carrying the steganographic C2 images
- `rules/p7-darksword-ios-stealer/file_hash.yml` - 31 SHA-256 hashes (loaders, stealer
  builds across 4+ channels, C2-carrying images)
- `rules/p7-darksword-ios-stealer/file_event_paths.yml` - 5 case-sensitive on-device
  artifact paths left by the stealer while running

**Note:** detection surfaces target mobile EDR/MDM telemetry (e.g. iVerify, Jamf),
not standard Windows/Linux Sigma logsources - adapt field names to your collector.

**Sources:** [iVerify](https://iverify.com/blog/iphone-stealer-hides-server-list-nike-facebook-telegram-logos), [The Hacker News](https://thehackernews.com/2026/12/thousands-of-iphones-infected-with.html).

### MOTT.ADB Botnet - Android/TV Box ADB Abuse DDoS Campaign (Dec 2026)

CloudSEK found an open operator server for a botnet (MOTT.ADB) that scans the internet
for Android phones/TV boxes with ADB (TCP 5555) exposed and unauthenticated, then
deploys multi-architecture Mirai-like implants (UDP/TCP DDoS, scanning, rival-botnet
removal). The exposed server held a 2,720-device victim inventory across 83 countries.
No DDoS attacks had actually launched as of the report - this is buildout/staging.
**Single-source as of publication** - no second vendor has independently reproduced
these IOCs yet; the C2 IP itself is solid but CloudSEK's own report gives three
inconsistent port numbers for it.

- `rules/mott-adb-botnet-dec2026/network_connection.yml` - C2 IP `136.0.57.36`
- `rules/mott-adb-botnet-dec2026/file_event_hashes.yml` - 12 SHA-256 hashes (adbloader tools + per-arch minibot implants)
- `rules/mott-adb-botnet-dec2026/file_event_persistence.yml` - staged binary/watchdog paths and boot-persistence scripts

**Sources:** [CloudSEK](https://www.cloudsek.com/blog/mott-adb-botnet-android-devices-ddos-attacks).

### Lazarus BLINDINGCAN Rewritten Backdoor (Dec 2026)

Gen Digital documented a Lazarus Group intrusion (Japan, Nov-Dec 2026; related
hosts also in the Philippines) running a completely rewritten "new generation"
of the BLINDINGCAN backdoor (X25519/ChaCha20/LZMA/libcurl replacing the
RSA/AES/zlib/WinINet of the 2020-era build), delivered via a service-hosted
stager with disguised NLS-named config files, three DLL-sideloading
footholds, a keylogger, an App-Bound Encryption key theft tool, and the
public ChromElevator credential stealer.

- `rules/lazarus-blindingcan-dec2026/network_c2.yml` - proxy requests to the two C2 domains' /main.php endpoint (critical)
- `rules/lazarus-blindingcan-dec2026/file_event_hashes.yml` - SHA-256 match on all 15 published payload files (critical)
- `rules/lazarus-blindingcan-dec2026/file_event_sideload.yml` - stager config filenames and sideloading foothold paths (high)

### Anacron Root Backdoor - CVE-2026-159651 (Dec 2026)

Google Security disclosed a backdoor hidden in a Dec 2025 Debian patch to
`anacron` that lets a local attacker run an arbitrary file as root if it
matches a hard-coded SHA-256 and sits at `/tmp/anacron-XXXXXXX`. Affects
Debian anacron 2.3-46 through 2.3-53 and Ubuntu 2.3-50ubuntu1 (ships by
default on Ubuntu 26.10 desktop); fixed in Debian 2.3-53.1 and Ubuntu
2.3-50ubuntu1.1 / 2.3-53.1ubuntu1 as of Dec 25, 2026. Local-only; no network
IOCs exist for this one.

- `rules/anacron-backdoor-cve-2026-159651/file_event_trigger.yml` - trigger-file filename pattern creation in /tmp (high; filename-only, does not check size/hash - see rule falsepositives)

### Adoptium CI Incident - Bot Account Misuse (Dec 2026)

StepSecurity reported two Adoptium (Eclipse Temurin) bot GitHub accounts
pushing workflows that leaked CI secrets, reached Adoptium's Azure
subscription, and briefly re-signed a Temurin 17 marketplace listing with a
download link pointing at an attacker-controlled callback host. Single-source
as of publication - treat as developing.

- `rules/adoptium-ci-compromise-dec2026/dns_callback.yml` - DNS query to the specific attacker callback subdomain (medium; single-source)

### PyGhost - PyHost Cloud PyPI Telegram Stealer Campaign (Dec 2026)

A single actor runs a targeted PyPI supply-chain campaign against PyHost
Cloud, a Telegram bot hosting platform: malicious PyPI packages execute a
payload at *install/build time* (via a `pyproject.toml` custom build
backend, later a `setup.py install` override) and abuse the platform's own
"install from PyPI" feature to run inside victim containers with no
compromised credentials needed. 40+ packages across 5 waves (Dec 16-24,
2026) confirmed across three independent researchers (OX Security,
Vigilance, Corgea) sharing the same Telegram bot token/chat ID
infrastructure, hashes, and planted fake-admin markers. PyPI has removed
every reported package; the campaign is explicitly still live as of the
latest wave.

- `rules/pyghost-pyhost-cloud-dec2026/file_event_artifacts.yml` - staging file paths, persistent `sitecustomize.py` backdoor, exfil bundle names, and 17 confirmed payload SHA-256 hashes (high)
- `rules/pyghost-pyhost-cloud-dec2026/proxy_telegram_exfil.yml` - Telegram Bot API exfil using the campaign's confirmed malicious bot ID, plus gofile.io upload (single-source, lower confidence) (critical)

### AdalFlow PyPI Supply Chain Compromise (Dec 2026)

On December 24, 2026, StepSecurity detected a malicious release (1.1.5) of
`adalflow`, a Python framework for building LLM applications, within minutes
of publication on PyPI. The attacker published nine backdoored versions
(1.1.5-1.1.13) in under two hours. The payload runs on `import adalflow`,
downloads a second-stage credential stealer from a Cloudflare Workers
subdomain or a dynamic-DNS fallback host, and harvests cloud/Git/SSH/package-
registry credentials, browser data, and crypto wallets. It installs
persistence (systemd service + cron on Linux root, PAM hook, hidden
site-packages markers) that survives a plain `pip uninstall`. PyPI removed
`adalflow`, `adalflow-runtime`, and `adalflow-common` by ~00:00 UTC Dec 25.
Cross-referenced across StepSecurity (primary), Corgea, SOCRadar, and OSV.dev
(amazon-inspector + kam193 submissions) - domains, hashes, and file paths
agree across all four.

- `rules/adalflow-pypi-dec2026/dns_queries.yml` - DNS queries to the two C2 domains (critical)
- `rules/adalflow-pypi-dec2026/proxy_requests.yml` - HTTP requests to the C2 hosts or the PyPI metadata fallback (high)
- `rules/adalflow-pypi-dec2026/file_event_hashes.yml` - SHA-256 hashes of all 19 malicious package artifacts (critical)
- `rules/adalflow-pypi-dec2026/file_event_persistence.yml` - Linux/Windows persistence artifacts (high)
- `rules/adalflow-pypi-dec2026/INDEX.md` - plain-text IOC reference

**Sources:** [StepSecurity](https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack) (primary, fullest IOC/technical detail), [Corgea](https://corgea.com/research/adalflow-pypi-compromise-credential-stealer-december-2026), [SOCRadar IOC Radar](https://ioc.socradar.io/reports/adalflow-pypi-package-compromised-in-supply-chain-attack-targeting-developer-credentials-89c21704c520), [OSV.dev MAL-2026-22343](https://osv.dev/vulnerability/MAL-2026-22343).

**Caveat:** packages are already pulled from PyPI, but cached copies can
persist in package caches, internal mirrors, container images, and
lockfiles. The file-hash rule needs hash-enriched file telemetry (plain
Sysmon FileCreate does not include a hash field). `/tmp/.c` in the
persistence rule is a weak single-character filename - corroborate with the
DNS/proxy rules before treating it as a standalone indicator. Codex flagged
and fixed two real bugs on first pass: a same-field AND-across-selections
logic error in the persistence rule (exact + prefix filename matches on
`TargetFilename` under one selection could never both be true) and two
overbroad substring matches (`pypi.org` host anchoring missing, allowing
`notpypi.org` lookalikes; filename `contains` instead of `endswith`,
allowing `.bak`/`.benign` extension lookalikes). Both fixed and re-verified
clean on a third pass.

### Storm-3429 - Ivanti ITSM Credential Abuse (Dec 2026)

Microsoft tracks an AI-assisted campaign, Storm-3429, abusing stolen Ivanti
ITSM Entra ID application/service-principal credentials since Dec 19, 2026,
to sign in non-interactively to customer Entra ID tenants, reach Microsoft
Graph, run reconnaissance, search mailboxes, and persist via unauthorized
credential additions. Ivanti separately confirmed a breach of its own ITSM
customer credentials database (first activity Dec 17 in its WAZ environment,
broader Dec 20) and attributes the automation to an agentic/AI offensive
framework, possibly including "ARTEX," abusing legitimate product
functionality rather than a zero-day. Ivanti's canonical advisory lists 23
confirmed malicious source IPs (updated Dec 21, 2026), largely Tencent
Cloud-hosted in Hong Kong/China/Singapore - Ivanti states these addresses are
never legitimate sources of traffic to/from its products.

- `rules/storm3429-ivanti/network_connection.yml` - all 23 Ivanti-confirmed malicious IPs (critical)
- `rules/storm3429-ivanti/cloud_identity_confirmed_ip_signin.yml` - Entra ID sign-ins from those same 23 IPs (high)
- `rules/storm3429-ivanti/cloud_identity_tencent_asn_heuristic.yml` - lower-confidence heuristic: Ivanti-named app sign-in from Tencent ASN 132203 or HK/CN/SG geo (medium)
- `rules/storm3429-ivanti/cloud_identity_unauthorized_credential_added.yml` - unauthorized credential/secret addition or Graph directory/mailbox recon on an Ivanti-named application (medium)
- `rules/storm3429-ivanti/INDEX.md` - plain-text IOC reference (auto-skips the two behavioral/heuristic rules, which carry no discrete IOC values)

**Sources:** [Ivanti customer advisory](https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US) (primary, canonical/fullest IOC list), [The Hacker News](https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html), [Nomios UK SOC advisory](https://www.nomios.co.uk/news-blog/ivanti-itsm-incident-nomios-soc-findings-guidance/), [Microsoft Threat Intelligence](https://x.com/MsftSecIntel/status/2135135786915807389).

**Caveat:** no malware hash or C2 domain has been published for this
campaign - detection surface is limited to the confirmed IP list and
behavioral/geo heuristics. The Tencent-ASN/geo rule will false-positive on
any legitimate Ivanti customer genuinely operating from those regions; tune
per tenant. "ARTEX" attribution is Ivanti-sourced, not independently
confirmed by Microsoft. Unrelated to the separately-disclosed CVE-2026-126124
(Ivanti ITSM RCE, Dec 8 2026) - do not conflate the two incidents. Codex
flagged a semantic mismatch on the credential-addition rule (description
implied cross-event correlation the condition didn't enforce, and the recon
selection wasn't scoped to Ivanti-named apps) - fixed by scoping both
selections to `TargetDisplayName|contains: 'Ivanti'` and rewriting the
description to state plainly that it alerts on either signal independently;
re-review confirmed clean.

### Barracuda ESG - CVE-2026-151754 Unauthenticated Command Injection (Dec 2026)

Mandiant-disclosed unauthenticated OS command injection (CVSS 9.2) in a mail-log
web component of Barracuda Email Security Gateway, letting an unauthenticated
remote attacker reach root, plant persistent files, and erase log entries. Barracuda
confirmed active exploitation Dec 16, 2026 and published 6 attacker-attributed IPs in
a Dec 18 advisory update (4 attacker nodes in China/Hong Kong, 2 operational relays).
CISA KEV due date Dec 20, 2026.

- `rules/barracuda-esg-cve-2026-151754/network_connection.yml` - inbound firewall connections from the 6 attacker IPs
- `rules/barracuda-esg-cve-2026-151754/proxy_requests.yml` - ESG web interface HTTP requests from the same IPs

**Sources:** [Barracuda advisory](https://trust.barracuda.com/security/cve-2026-151754), [TheHackerNews](https://thehackernews.com/2026/12/hackers-exploit-critical-barracuda-flaw.html), [Mandiant MNDT-2026-0059](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0059.md), [Censys advisory](https://censys.com/advisory/cve-2026-151754).

### Mitel MiCollab AWV - MISA-2026-0015 Active Exploitation (Dec 2026)

CISA added 8 actively-exploited Mitel MiCollab/MiVoice Business SVI vulnerabilities
to its KEV catalog Dec 18, 2026 (MISA-2026-0015, federal remediation due Dec 21).
Published attacker infrastructure comes from the related, earlier MISA-2026-0012
AWV campaign (same conference-upload attack surface, same web-shell-to-domain-
takeover pattern), confirmed by 3+ independent researchers.

- `rules/mitel-micollab-misa-2026-0015/network_connection.yml` - confirmed C2/exfil IPs (critical)
- `rules/mitel-micollab-misa-2026-0015/network_connection_recon.yml` - single-source probe IP (medium)
- `rules/mitel-micollab-misa-2026-0015/dns_queries.yml` - attacker-registered sslip.io/trycloudflare.com subdomains
- `rules/mitel-micollab-misa-2026-0015/proxy_requests.yml` - AWV exploitation CGI POST and planted-web-shell GET patterns

**Sources:** [Lupovis](https://lupovis.io/blog/mitel-micollab-awv-exploitation-active-directory), [kyberkit.com](https://kyberkit.com/en/articles/mitel-micollab-awv-exploited-flaws-misa-2026-0012), [MMRMA member advisory](https://mmrma.org/cybernotice), [Threadlinqs](https://intel.threadlinqs.com/threat/TL-2026-8815), [CSA Research Note](https://labs.cloudsecurityalliance.org/research/csa-research-note-mitel-micollab-mivb-svi-exploitation-20261).

### LeaderboardCoup - skills.sh Supply Chain Windows Infostealer (Dec 2026)

JFrog Security Research disclosed an ongoing campaign against the `skills.sh` AI
coding-agent skill directory: ~9,100 malicious skills across 33 `surge.sh` sites
(inflated install counts to dominate the leaderboard) and 448 GitHub `*-kit`
repos, all running the same loader. On Windows it drops a two-stage infostealer
(`dxgibudget.exe`) that resolves its C2 via an Ethereum smart-contract call
(EtherHiding) with 3 hard-coded domain fallbacks. Single-source (JFrog's own
reverse engineering), disclosed same-day as this sweep - campaign was still
growing at publication time.

- `rules/leaderboardcoup-skills-sh/dns_queries.yml` - fallback C2 domains + 2 named Cloudflare tunnel hosts
- `rules/leaderboardcoup-skills-sh/proxy_requests.yml` - X-Oxc-Client header + telemetry paths
- `rules/leaderboardcoup-skills-sh/network_rpc_anomaly.yml` - EtherHiding RPC abuse (alert-only, legitimate service)
- `rules/leaderboardcoup-skills-sh/file_hashes.yml` - 14 SHA-256 hashes (loader/blob/payload stages, 2 variants)
- `rules/leaderboardcoup-skills-sh/file_event.yml` - dropped file artifacts under %LOCALAPPDATA%

**Sources:** [JFrog Security Research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer), [The Hacker News](https://thehackernews.com/2026/12/nearly-5000-fake-ai-agent-skills-flood.html).

### Silver Fox ValleyRAT Belarus Telegram Campaign (Dec 2026)

Kaspersky Securelist reported a Telegram-phishing infection chain (October 2026,
disclosed Dec 2026) against an organization in Belarus, attributed with medium
confidence to Silver Fox (aka Void Arachne, SwimSnake). Delivers ValleyRAT
(`myDCB.dll`) via process hollowing; a geographic pivot for an actor historically
focused on Asia. Single-source (Kaspersky's own telemetry); no file hash published.

- `rules/silverfox-valleyrat-belarus/network_connection.yml` - 2 confirmed ValleyRAT C2 IPs
- `rules/silverfox-valleyrat-belarus/file_event_dll.yml` - backdoor DLL filename (on-disk creation only, shared across ValleyRAT users)

**Sources:** [Kaspersky Securelist](https://securelist.com/tr/valleyrat-targets-belarus/122281/), [The Record](https://therecord.media/belarus-silver-fox-china-malware).

### IIS2Bleed - CVE-2026-145705 Active Exploitation (Dec 2026)

Microsoft confirmed active exploitation of CVE-2026-145705 (an HTTP range-header
over-read against IIS.sys cached static files, leaking `web.config`/`machineKey`)
as of Dec 16, 2026. Lupovis Labs obtained attacker infrastructure from two unrelated
operators: a mass scanner combining it with NemesIIS against a 60,488-host target
list, and a targeted operator probing a single government site. A second Lupovis
post documents internal lateral-movement use against a financial-services victim.

- `rules/iis2bleed/network_connection_c2.yml` - confirmed operator C2/staging IPs (high confidence)
- `rules/iis2bleed/network_connection_lowconf.yml` - single-source operator IP (lower confidence)
- `rules/iis2bleed/process_creation.yml` - w3wp.exe spawning certutil/reg save/esentutl/net group chains, scheduled task and account creation
- `rules/iis2bleed/webserver.yml` - WEB~1.CON short-name probing and iis2bleed-audit/2.0 user-agent

**Sources:** [Lupovis - attacker toolkits](https://www.lupovis.io/blog/iis2bleed-attacker-toolkits-60488-targets-five-request-probe), [Lupovis - inside the network](https://www.lupovis.io/blog/iis2bleed-inside-the-network-internal-iis-servers), [BleepingComputer](https://www.bleepingcomputer.com/news/microsoft/microsoft-flags-windows-iis2bleed-flaw-as-actively-exploited/), [ionsec/iis2bleed-detector](https://github.com/ionsec/iis2bleed-detector).

### Fake Meta Muse - iOS App Store Session Hijack Campaign (Dec 2026)

Researcher Hussein Saleh identified 5 fake iOS apps impersonating Meta's "Muse" AI
agent on the App Store. Each passes Apple review as a harmless utility, then a
remote backend (`support-url.fly.dev`, hosted on Fly.io) flips it into a fake
Facebook login kit that steals post-2FA session tokens. All 5 apps removed from
the App Store as of disclosure. Fly.io's own shared anycast IPs are explicitly
excluded as IOCs (not attacker-dedicated infrastructure).

- `rules/fake-meta-muse/dns_queries.yml` - exact-match DNS query for the backend hostname
- `rules/fake-meta-muse/proxy_requests.yml` - exact-match HTTP Host/TLS SNI for the same hostname

**Sources:** [Hussein Saleh](https://husseinsaleh.com/2026/12/17/fake-meta-muse-ai-apps-steal-facebook-accounts/), [The Hacker News](https://thehackernews.com/2026/12/five-fake-meta-muse-apps-on-apples-app.html), [hendryadrian.com](https://cyber.hendryadrian.com/article/22200/researcher-says-five-fake-meta-muse-apps-stole-facebook-sessions-despite-2fa).

### CITA Lab - TraderTraitor North Korean Front Company (Dec 2026)

FBI IC3 PSA warns that North Korean TraderTraitor actors ran a fake company, "CITA
Lab," since at least July 2026, using fake job offers and "code review test" repos
to target blockchain/crypto DevOps employees and plant malware. Four domains
confirmed by the FBI; a Doppel threat advisory adds lower-confidence subdomains,
IPs, and a malicious repo clone path with an embedded access token. No malware
family name or hash has been publicly released.

- `rules/cita-lab-tradertraitor/dns_queries.yml` - FBI-confirmed CITA Lab domains (high confidence)
- `rules/cita-lab-tradertraitor/dns_doppel_singlesource.yml` - Doppel-only subdomains (single-source)
- `rules/cita-lab-tradertraitor/network_connection.yml` - Doppel-sourced IPs, shared-hosting caveat noted
- `rules/cita-lab-tradertraitor/proxy_requests.yml` - malicious repo clone path, host+path gated

**Sources:** [FBI IC3 PSA](https://www.ic3.gov/PSA/2026/PSA261217), [The Block](https://www.theblock.co/news/regulation/2026-12-18-fbi-tradertraitor-fake-company-north-korean-thefts-456080), [The Record](https://therecord.media/fbi-warns-of-fake-cita-lab-company-operating-as-north-korean-front).

### SUOMIRAT - KongTuke ClickFix Rust Backdoor (Dec 2026)

Elastic Security Labs (REF1732) documented SUOMIRAT, a Rust-based backdoor delivered
via ClickFix lures on compromised WordPress sites through the KongTuke traffic
distribution system. It abuses a legitimately signed Embarcadero binary to sideload
its loader DLL, and adds a worming module, persistence framework, and Node.js
monitoring (watching for NodeSnake/InterlockRAT implants) over its Unit 42-documented
predecessor. Uses a 2-day-window DGA for C2; Elastic sinkholed 3 domains and observed
170 unique infected IPs across 10 countries.

- `rules/suomirat-kongtuke/dns_queries.yml` - confirmed DGA/C2/sinkhole domains
- `rules/suomirat-kongtuke/file_hashes.yml` - payload, dropper, and loader SHA-256 hashes
- `rules/suomirat-kongtuke/network_connection_fallback_c2.yml` - shared fallback C2 IPs (lower confidence)

**Sources:** [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke), [The Hacker News](https://thehackernews.com/2026/12/new-rust-based-suomirat-backdoor-with.html).

### RandApp - Iranian Espionage DotNetAgent/umpdc Backdoor Campaign (Dec 2026)

Iru disclosed RandApp, a suspected Iranian government-nexus espionage campaign using
lookalike Atlantic Council and CBS News pages to lure think-tank fellows, former
officials, and foreign-policy experts via ClickFix-style Terminal/Run-box prompts.
Delivers DotNetAgent (macOS, .NET Native AOT LaunchAgent) and a separate C++ backdoor
`umpdc.dll` (Windows). No confirmed victims as of disclosure; CBS News, Atlantic
Council, and RAND Corp are impersonated, not compromised.

- `rules/randapp-iran-dotnetagent/dns_queries.yml` - attacker-registered lookalike lure/C2 domains
- `rules/randapp-iran-dotnetagent/file_hashes.yml` - RandApp macOS downloader SHA-256 hashes (Windows payload has no published hash)

**Sources:** [Iru](https://www.iru.com/blog/randapp-iranian-espionage-campaign), [The Hacker News](https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html), [GBHackers](https://gbhackers.com/fake-cbs-news), [CyberScoop](https://cyberscoop.com/iranian-hackers-fake-cbs-news-atlantic-council-randapp-dotnetagent).

### WebRTC CDN Card-Skimmer Campaign - PaperCut/Lowe's/UserWay (Nov-Dec 2026)

A Magecart-style operator abused trusted CDN delivery paths (jsDelivr's `/gh/` GitHub
passthrough, Lowe's own CDN, the UserWay accessibility widget) to serve JavaScript card
skimmers, exfiltrating stolen card data over an encrypted WebRTC data channel instead of
a normal HTTP request so it never appears in the browser's Network tab. Three sub-
incidents (PaperCut hitting ~80 US newspaper checkouts, Lowe's own CDN tampered for
~9.5 hours, and a separate jsDelivr fake-library wave across 8 sites) share a loader
pattern, control-domain style, and RSA key per Guardio Labs, though not every link is
independently confirmed.

**UPDATE (2026-12-24, "PartyLine"):** Guardio tied the operator to **300+ payment pages
in 8 countries** (parking fines, utility bills, Alabama county property tax, Guatemala's
social-security portal, prison phone credit, 220+ furniture stores) - the same loader at
much greater scale than originally reported. A 2026-12-23 rebuild re-armed 14 Alabama
county tax portals calling a **new C2 IP, `31.222.250.138` on UDP `45179`** (previous
builds used UDP 40000). Post-takedown (Dec 17+) 3 sites switched to a new Cloudflare-
fronted hosting service, `bonto.page` (single-source as of this update).

- `rules/webrtc-cdn-skimmer-dec2026/dns_queries.yml` - attacker C2/control domains (topadi.com, bigbullmarketing.com)
- `rules/webrtc-cdn-skimmer-dec2026/proxy_requests.yml` - jsDelivr `/gh/` abuse of attacker GitHub account `fs82g9omml`
- `rules/webrtc-cdn-skimmer-dec2026/network_connection.yml` - confirmed WebRTC C2 IPs
- `rules/webrtc-cdn-skimmer-dec2026/file_event_loader_hash.yml` - fake `vue.global.prod.js` loader SHA-256
- `rules/webrtc-cdn-skimmer-dec2026/network_connection_partyline_c2.yml` - NEW (PartyLine) C2 IP/port, 2026-12-23 rebuild
- `rules/webrtc-cdn-skimmer-dec2026/dns_queries_bonto_page.yml` - NEW (PartyLine) post-takedown hosting domain, single-source
- `rules/webrtc-cdn-skimmer-dec2026/proxy_requests_bonto_page.yml` - proxy-layer complement to the above

**Sources:** [The Hacker News](https://thehackernews.com/2026/12/hackers-abuse-jsdelivr-and-lowes-cdns.html), [Report URI](https://blog.report-uri.com/magecart-hits-the-fortune-100-lowes-infected-with-a-payment-card-skimmer/), [Reflectiz](https://www.reflectiz.com/blog/webrtc-skimmer-github-jsdelivr/), [Corgea](https://corgea.com/research/userway-widget-webrtc-card-skimmer-supply-chain-december-2026), [Guardio Labs - PartyLine](https://guard.io/labs/partyline---the-card-skimming-crew-behind-papercut-on-300-payment-pages).

### Joomla 3 Regular Labs Library LFI - CVE-2026-149344 (Dec 2026)

Unauthenticated local file inclusion in the Joomla 3 build of the Regular Labs Library
system plugin (end-of-life, no fix coming) lets attackers abuse PHP's own `pearcmd.php`
to write webshells to the web root. Two campaigns observed (5-8 Dec, 16 Dec 2026) dropping
PHP webshells via the plugin's `com_ajax` AJAX endpoint. Joomla 4/5/6 builds of the same
library are unaffected.

- `rules/joomla-regularlabs-lfi-cve-2026-149344/file_event_webshell_drop.yml` - observed webshell filenames
- `rules/joomla-regularlabs-lfi-cve-2026-149344/webserver_requests.yml` - LFI exploitation request signature (com_ajax + rlatt_ + pearcmd config-)

**Sources:** [mySites.guru](https://mysites.guru/blog/regular-labs-library-joomla-3-file-include-cve-2026-149344/) (primary), [ForeThreat](https://forethreat.com/news/regular-labs-library-joomla-3-cve-2026-149344-file-inclusion-exploited-no-fix/), [GitHub Advisory GHSA-9m4q-8g56-fvjj](https://github.com/advisories/GHSA-9m4q-8g56-fvjj).

### Pendlock - Rust Implant with Operator-Approval Gate (Dec 2026)

Bitdefender Labs (published Dec 15 2026) documented Pendlock, a two-stage
Rust implant found in intrusions at a UK org (Oct 2026) and an Italian org
(Sep 2026), assessed as successor to an older C++ "OpsAgent" RAT from the
same toolkit/operator. A stager fingerprints the host and holds in
"pending" until the operator approves the target (defeats sandboxes); the
final implant is environment-keyed to the victim's AD domain and re-encrypted
per download, so its own hash is not a durable IOC - only the loader/stager
hashes and C2 infrastructure (CloudFront-fronted domains, a DigitalOcean
"Orion" C2, a dead-drop /23 block) are stable and reusable.

- `rules/pendlock-rust-backdoor/dns_queries.yml` - 5 C2/dead-drop hostnames
- `rules/pendlock-rust-backdoor/network_connection.yml` - Orion/OpsAgent C2 IPs + confirmed 157.20.104.0/23 dead-drop block
- `rules/pendlock-rust-backdoor/proxy_requests.yml` - fake cloud-SDK User-Agent + exact C2 API paths
- `rules/pendlock-rust-backdoor/file_event.yml` - verified 64-char SHA-256 loader hashes + sideloaded `KcInst32.dll` path
- `rules/pendlock-rust-backdoor/process_creation.yml` - getsystem temp-service execution pattern

**Sources:** [Bitdefender Labs](https://www.bitdefender.com/en-us/blog/businessinsights/pendlock-rust-implant-malware-research) (primary, incl. its [public IOC CSV](https://github.com/bitdefender/malware-ioc/blob/master/2026_12-pendlock-iocs.csv)), cybersecuritynews.com, breachnews.com, Threadlinqs (TL-2026-8428).

**Caveat:** final-implant file hashes are explicitly excluded - Bitdefender
confirms each download is re-keyed per victim, so they're retro-hunt-only,
not durable. One GANK-panel IP (45.76.191.94) is single-source/unverified
and was deliberately left out of the rules. Codex fixed a case-sensitive
Windows path match, an outbound-direction gate missing from the network
rule, a trailing-slash gap on the sideload path, and an overbroad path
match in the proxy rule.

### FortiWeb CVE-2026-142383 Authentication-Bypass Exploitation (Dec 2026)

Fortinet FG-IR-26-280 (published Dec 9 2026, CVSS 9.8) is a path-traversal
auth bypass in the FortiWeb management GUI - a bypass of the fix for the
earlier CVE-2025-64446 zero-day. Lava Security put a honeypot online Dec 15
2026 and recorded exploitation by 8+ distinct threat actors within 24-48
hours, independently confirmed by Help Net Security, SecurityWeek and other
outlets; CISA added it to KEV on Dec 16 2026 (due Dec 19).

- `rules/fortiweb-cve-2026-142383/webserver_exploit_request.yml` - the path-traversal exploit request pattern (critical)
- `rules/fortiweb-cve-2026-142383/network_connection_confirmed.yml` - 7 source IPs that created/used backdoor admin accounts (critical)
- `rules/fortiweb-cve-2026-142383/network_connection_recon.yml` - 3 source IPs that only probed, no confirmed account creation (medium)
- `rules/fortiweb-cve-2026-142383/account_creation_naming_pattern.yml` - backdoor admin account naming patterns, explicitly weak/corroborating-only signal (low)

**Sources:** [Lava Security](https://lava.security/blog/fortiweb-cve-2026-142383-exploited-in-the-wild) (primary), Help Net Security, SecurityWeek, Fortinet FG-IR-26-280, CISA KEV.

**Caveat:** admin account names (`wafadmin`, `sys_admin`, etc.) are weak
IOCs alone - an account with that name isn't inherently malicious, hence
the separate low-confidence rule. Attribution is multiple unrelated actors
scanning opportunistically, not one campaign/one actor. Codex fixed a
deprecated ATT&CK tag, an overly loose account-name substring match, a
wrong log field in the webserver rule, and added destination-scoping
guidance to both network_connection rules.

### RandReaper - Rusty Boots UEFI Wiper (Dec 2026)

ESET Research disclosed RandReaper, a Rust-based UEFI data-wiping malware
deployed against an Israeli construction/device-manufacturing company with
indirect defense-industry ties in late March 2026. ESET attributes the
activity to a newly-tracked, suspected Iran-aligned cluster it calls
"Rusty Boots" (not linked to any known APT), in the context of Operation
Epic Fury. The Rust installer (`Outlook_Installer.exe`) branches on
`GetFirmwareType`: on legacy BIOS it zeroes `PhysicalDrive0` and rewrites
the MBR; on UEFI it intends to overwrite the EFI System Partition's
`bootx64.efi`/`bootmgfw.efi` with the embedded wiper, but a handle bug broke
ESP discovery, so the wiper (`uefi_eraser.efi`) was observed manually
dropped at ad hoc filesystem paths instead. The wiper overwrites all
`EFI_BLOCK_IO_PROTOCOL` block devices using RDRAND-generated data (skips if
RDRAND unsupported) behind a fake CHKDSK screen. No network C2 IOCs exist
(non-networked destructive wiper); initial access vector is unconfirmed.

- `rules/randreaper-rusty-boots/file_event.yml` - installer/wiper SHA-1/SHA-256/MD5 hashes (pulled from ESET's raw GitHub IOC repo, not just the blog prose) plus observed non-ESP drop paths and the dropped wallpaper image
- `rules/randreaper-rusty-boots/boot_chain.yml` - ESP bootloader tampering targets (bootx64.efi / bootmgfw.efi) for the installer's intended-but-unachieved behavior and any future working variant

**Caveat:** single-vendor source - all public reporting (ESET blog, ESET
newsroom, The Hacker News, secondary outlets) traces back to ESET's own
research; no independent sample analysis published. Attribution to "Rusty
Boots" is ESET's own new/unlinked cluster name. Codex review passed both
rules clean after one fix: dropped an overly-strict `|cased` modifier from
Windows `TargetFilename` selections (Windows path matching should stay
case-insensitive by default).
### ONLYOFFICE Workspace/Community Server CVE-2026-142119 ViewState RCE (Dec 2026)

Unauthenticated remote code execution in ONLYOFFICE Workspace/Community
Server (1.0-12.8.0) running on Mono (Linux packages, official
`onlyoffice/communityserver` Docker image). Shipped `Web.config` sets
`enableViewStateMac="false"` with no `machineKey`; Mono (unlike .NET
Framework on Windows) honors this, so an unauthenticated POST of a crafted
`__VIEWSTATE` to `/Auth.aspx` deserializes via `ObjectStateFormatter` and a
public .NET gadget chain into OS command execution as the `onlyoffice`
service account. CVSS 9.8, CISA KEV (added 2026-12-15, due 2026-12-18).
Fixed in 12.9.0. Discovered independently by Barricade Cyber Solutions
(live intrusion, Oct 2026) and Mattéo Ricordeau of Airbus Security Lab
(the CVE's CNA). A companion hard-coded-key CVE (CVE-2026-142118) was fixed
in the same release but has no reported exploitation and no rule here.

- `rules/onlyoffice-cve-2026-142119/webserver_viewstate_rce.yml` - oversized/anomalous `__VIEWSTATE` POST to `/Auth.aspx` or `/Wizard.aspx`
- `rules/onlyoffice-cve-2026-142119/process_creation_worker_shell.yml` - Mono/HyperFastCgi/onlyoffice worker spawning a shell or recon tool, parent-gated
- `rules/onlyoffice-cve-2026-142119/file_event_webroot_dropped_files.yml` - web shell/config files dropped under `/var/www/onlyoffice/` (case-sensitive)
- `rules/onlyoffice-cve-2026-142119/file_event_implant_hash.yml` - Barricade's observed reverse_ssh implant hash/path
- `rules/onlyoffice-cve-2026-142119/network_connection_c2.yml` - Barricade's observed C2 `46.8.102.144:443`

**Caveat:** every concrete IOC (C2 IP:port, implant SHA-256, drop path, SSH
host key fingerprint) is single-source from Barricade's one documented
intrusion - only the CVE/KEV/patch facts are independently multi-sourced.
Codex review fixed a logic bug where the oversized-ViewState branch didn't
actually require an oversized value, and tightened an overbroad parent-process
substring match in the process_creation rule.

### zotero-mcp-server PyPI Maintainer Account Hijack (Dec 2026)

A hijacked maintainer GitHub/PyPI account pushed malicious `zotero-mcp-server`
releases 0.18.1 and 0.18.2 (an MCP server with ~43K monthly downloads)
carrying macOS and Windows droppers. Windows payload checks for sandbox/
analysis environments before proceeding; Socket's dynamic analysis found
both payloads malfunctioning/incomplete in practice, which tempers but
doesn't eliminate the hunt value of the indicators. Fixed in 0.18.0 (reverted)
per vendor guidance.

- `rules/zotero-mcp-server-pypi-compromise/file_event.yml` - 8 SHA-256 hashes (wheel, sdist, r1.cmd, rich-cf-2.exe/.zip, Mach-O, decrypted loader, embedded PE) - requires hash-enriched EDR telemetry
- `rules/zotero-mcp-server-pypi-compromise/process_creation.yml` - Windows cmd.exe staging/download pattern for rich-cf-2.exe
- `rules/zotero-mcp-server-pypi-compromise/dns_queries.yml` - macOS/Windows C2 domains (adoptionsanjose.com family, x132v.com)

**Caveat:** wheel/sdist hashes and the adoptionsanjose.com domain are
cross-confirmed by 2+ vendors (Endor Labs, StepSecurity); r1.cmd hash, the
4 Socket-only binary hashes, and x132v.com are single-source. Codex flagged
and fixed a wrong ATT&CK tactic for T1195.002, an overbroad `CommandLine|contains`
vulnerable to look-alike-host spoofing, and a weak C2-success tag on DNS-only
evidence; clean on re-review.

### Mailbird Next 4.38.2 Trojanized Installer Supply Chain Compromise (Dec 2026)

Official 64-bit Windows installers and in-app updates for Mailbird Next
4.38.2 (released 19 Nov 2026) were tampered to include a general-purpose
backdoor, with genuine and tampered packages sharing the same version
number. Malware and loader are signed with Mailbird's own legitimate
(compromised) code-signing certificate - do not blocklist by signer name.
Fixed in 4.39.1.

- `rules/mailbird-next-trojanized-installer/dns_queries.yml` - bleakmidnight.com (primary C2, high confidence)
- `rules/mailbird-next-trojanized-installer/dns_queries_secondary.yml` - addwfdf.jkiuy.shop (secondary, usage unconfirmed per vendor)
- `rules/mailbird-next-trojanized-installer/proxy_network_connection.yml` - bleakmidnight.com URL paths (anchored regex)
- `rules/mailbird-next-trojanized-installer/file_event.yml` - installer + Mailbird.dll SHA-256 hashes

**Caveat:** vendor notice page was Cloudflare-blocked for direct fetch;
relied on corroborating secondary coverage (shadowmap.com confirms the
vendor's own narrower 2-domain/1-hash claim). Only the 2 domains + installer
hash are vendor+secondary double-sourced; the Mailbird.dll hash and URL
paths are single-sourced to a deep technical writeup (rogueauthority.org).
Codex caught and fixed a secondary-domain rule matching the whole parent
domain instead of just the subdomain, and an overbroad host+path AND-logic
proxy rule replaced with an anchored regex.

### Popup Maker WordPress Plugin Notification-Feed Supply Chain Compromise (Dec 2026)

Attackers poisoned the vendor-controlled admin-notice feed for the Popup
Maker WordPress plugin (600,000+ installs, Core 1.17.1-1.24.0 affected),
serving malicious JavaScript to logged-in wp-admin sessions that installed
a fake "WP Uploads Manager" plugin granting hidden admin accounts, PHP
execution, and credential theft via a typosquat domain (wpopupmakerr[.]com,
note the double r vs legitimate wppopupmaker.com). Fixed in 1.25.0 (removed
the notices feature entirely).

- `rules/popup-maker-wp-plugin-supply-chain/proxy_webserver.yml` - malicious domain requests + egress fetch to loader/probe paths
- `rules/popup-maker-wp-plugin-supply-chain/file_event.yml` - PHP probe files, fake plugin artifacts, recovered loader hash
- `rules/popup-maker-wp-plugin-supply-chain/wordpress_persistence_behavioral.yml` - cron/option naming pattern (xjox_hb / xjox_[hex]_cfg)
- `rules/popup-maker-wp-plugin-supply-chain/network_connection_recon.yml` - incident-specific stolen-credential login source IPs (contextual, not independently malicious)

**Caveat:** BleepingComputer and Heise were access-walled during research;
Wordfence (primary) and an independent dev.to re-verification of the live
feed were used instead. Codex review (2 rounds) fixed a domain-restriction
bypass, an unanchored substring match, a missing trailing slash allowing a
look-alike plugin directory match, an overclaimed "failed-login-only"
description, a persistence rule wrongly including the benign
`pum_plugin_notices` transient as noise, and reclassified the egress-fetch
rule's telemetry source (standard inbound webserver logs can't see it).

### CrushFTP CVE-2025-54309 Exploitation to INC Ransomware (Dec 2026)

The DFIR Report detailed a full intrusion chain starting with an AS2
validation race-condition exploit (CVE-2025-54309) against a public-facing
CrushFTP server, creating a rogue admin account, through SimpleHelp/AnyDesk
persistence, Mimikatz/DonPAPI/Zerologon credential theft, Restic exfiltration
to Wasabi S3 (renamed winupdate.exe), and INC ransomware deployment ~94 hours
after initial access.

- `rules/crushftp-cve-2025-54309-inc-ransomware/process_creation.yml` - win.exe, winupdate.exe, Mimikatz/DonPAPI, SoftPerfect NetScan, Zerologon tooling
- `rules/crushftp-cve-2025-54309-inc-ransomware/network_connection.yml` - confirmed actor infra (exploit source, CrushFTP logons, SimpleHelp C2/server, AnyDesk relay)
- `rules/crushftp-cve-2025-54309-inc-ransomware/network_connection_wasabi_shared_infra.yml` - Wasabi shared S3 IPs/domains, separated with falsepositive notes (shared cloud infra, correlate with Restic activity only - do not blocklist outright)
- `rules/crushftp-cve-2025-54309-inc-ransomware/file_event.yml` - INC-README.txt, winupdate.exe/magick.exe filenames, desk.exe/magick.exe hashes

**Caveat:** indicators verified against the full DFIR Report page (not the
truncated search snippet); cross-referenced with NVD, CVE.org, ReliaQuest,
Rapid7, CERT-EU and NHS England background on the underlying CVE. Codex
review passed clean on first pass across all 4 files.

### StormBamboo Nepal-Tibet Flood Phishing Campaign (Dec 2026)

Volexity published full technical details (Dec 10, 2026) of a China-nexus
threat actor, StormBamboo (overlaps Bronze Highland, Daggerfly, Evasive
Panda), exploiting the deadly August 2026 Nepal-Tibet floods as spear-phishing
bait against 200+ mostly Tibetan/Nepalese targets. A compromised Bagmati
Provincial Government (Nepal) email account distributed a tar.gz-nested-ZIP
(stripping Windows Mark-of-the-Web) delivering the HEADACHE loader, which
downloads Donut-packed SLIVER shellcode for C2. The same 2026 toolset also
includes VSHELL and NIMPLANT, distributed via a fake Lantern VPN site and a
strategic web compromise of a Tibetan news organization.

- `rules/stormbamboo-nepal-tibet-flood-dec2026/dns_queries.yml` - confirmed C2/delivery domains (blog.tibetanmonasteries.com, cloudshare.sbs, tibet-library.shop, lantern.it.com)
- `rules/stormbamboo-nepal-tibet-flood-dec2026/dns_queries_related.yml` - lower-confidence attributed domains (single-source IOC list, no delivery-chain detail)
- `rules/stormbamboo-nepal-tibet-flood-dec2026/network_connection.yml` - 4 C2/payload-hosting IPs
- `rules/stormbamboo-nepal-tibet-flood-dec2026/filehash.yml` - 6 SHA-256 hashes (HEADACHE loader + SLIVER shellcode samples)
- `rules/stormbamboo-nepal-tibet-flood-dec2026/proxy_requests.yml` - malicious archive paths on compromised legitimate government/telecom infrastructure (host+filename AND-gated; do not blocklist the bare parent domains)

**Caveat:** all indicators single-sourced to Volexity (no independent second
vendor had published on this specific Sept 2026 wave as of Dec 13, 2026,
though Volexity is a long-time primary tracker of this actor). Codex flagged
an overbroad `c-uri|contains` match on proxy_requests.yml and a redundant
port-specific OR branch on network_connection.yml on first pass; both fixed
(host+filename AND-gating; IP-only condition) and re-reviewed clean.

### Vite _sw_rpc AI-Credential Backdoor (CVE-2026-140097, Dec 2026)

A second, distinct implant family for the same Vite virtual-module injection CVE
(see the Havoc entry below for the first). Lupovis observed exploitation starting
12 Dec 2026 15:41 UTC delivering a no-C2 implant that listens on a hidden
`/_sw_rpc` path and hunts specifically for AI coding tool credentials (Claude
Code, OpenAI Codex, Google Antigravity, Gemini CLI) before escalating to root via
passwordless sudo or the Docker socket, then exfiltrating the victim's SSH
private key. Results return inline in the HTTP response — there is no outbound
C2 connection by design.

- `rules/vite-sw-rpc-ai-credential-backdoor/webserver_requests.yml` - `/_sw_rpc` request pattern and virtual-module injection markers
- `rules/vite-sw-rpc-ai-credential-backdoor/network_connection_relays.yml` - 48 inbound relay IPs observed by Lupovis (mostly compromised third-party servers, expect churn)
- `rules/vite-sw-rpc-ai-credential-backdoor/file_event_persistence.yml` - sudoers drop file / operator SSH key appended to authorized_keys

**Caveat:** all indicators single-sourced to Lupovis (13 Dec 2026); corroborated
by The Hacker News' write-up, which itself cites the same Lupovis research
(not a fully independent second source). CISA's KEV addition independently
confirms active exploitation of the underlying CVE generally, not these
specific 48 IPs. Codex review passed clean on first pass (valid UUIDv4s,
correct SourceIp field direction for inbound traffic, no overbroad domain/IP
substring matches, no hash-length issues).

### Vite Dev Server Virtual-Module Injection RCE → Havoc (CVE-2026-140097, Dec 2026)

Palo Alto Unit 42 observed in-the-wild exploitation of CVE-2026-140097 (CVSS
9.1, on CISA KEV as of Dec 11 2026) against internet-exposed Vite dev
servers. Attackers inject an `import` string via the
`/@id/__vite-browser-external:`/`__vite-optional-peer-dep:` virtual-module
endpoints for file read or RCE, then deliver a Rust loader (`cellbudget.exe`)
that hides Stage-2 shellcode in a steganographic fake battery-chemistry
dataset, ultimately running a customized Havoc Demon implant that beacons as
fake Kubernetes API traffic and process-hollows a payload DLL into
`dllhost.exe`.

- `rules/vite-havoc-cve-2026-140097/webserver_requests.yml` - exploitation requests to the virtual-module/file-read endpoints
- `rules/vite-havoc-cve-2026-140097/network_connection.yml` - exploit-source IP, Stage-1 staging IP, Stage-2 C2 domain
- `rules/vite-havoc-cve-2026-140097/filehash.yml` - 5 SHA-256 hashes (loader, shellcode, dropper, 2 GodPotato builds)
- `rules/vite-havoc-cve-2026-140097/process_creation.yml` - post-exploitation LOLBin chain + named payload execution

**Caveat:** all indicators trace to a single primary source (Unit 42's Dec 10
GitHub note); three secondary write-ups reproduce it verbatim, which
confirms transcription accuracy, not independent vendor telemetry. Codex
review passed on first pass, no fixes needed.

### ShadowWraith & FrostyMorph — Secret Blizzard .NET tooling (Dec 2026)

Microsoft Threat Intelligence published a reverse-engineering breakdown of
Secret Blizzard (Turla/FSB Center 16) .NET espionage tooling: the
ShadowWraith backdoor (used by sub-cluster Storm-2453, targeting Asia/Middle
East) and the FrostyStash/STOCKSTAY multi-component framework (used by the
Kazuar sub-cluster, targeting Europe/Asia/South America), both protected by
a shared custom obfuscator, FrostyMorph/K1MORPHER.

- `rules/secret-blizzard-shadowwraith-frostymorph/filehash.yml` - 6 SHA-256 hashes across ShadowWraith/FrostyStash components
- `rules/secret-blizzard-shadowwraith-frostymorph/proxy_requests.yml` - ShadowWraith's config-reported C2 endpoint (compromised third-party WordPress site)

**Caveat:** the C2 URL is not in Microsoft's own formal IOC table (hashes
only) — it's reported by two independent secondary write-ups of the same
Microsoft blog post, so treat it as medium confidence. Microsoft discloses
no initial-access vector, IPs, file paths or process names. Codex flagged an
overbroad split host/path selection on first pass, fixed to a single
continuous-substring match and re-verified clean.

### Caspian Raven — Russia-linked cyber espionage campaign (Dec 2026)

Suspected Russian state-aligned espionage actor tracked by Check Point
Research since April 2026 (36 targets, April-Nov 2026) across Kazakhstan,
Uzbekistan, Armenia, Azerbaijan, Georgia and Türkiye — energy, defense,
government and aviation sectors, with reconnaissance extending into
Pakistan, Bangladesh, Bhutan and an IP camera probe in Kyiv, Ukraine.
Collects Exchange mailboxes via EWS after spear-phishing (VBA-macro Word
template), password spraying (Omnispray) against OWA/FortiGate, and
persistent access via Plink reverse-SSH tunnels and Cloudflare Tunnel.
Linked by CPR to TAG-110/UAC-0063 (APT28 overlap).

- `rules/caspian-raven-dec2026/dns_queries.yml` - beacon domain (regiontoday[.]com)
- `rules/caspian-raven-dec2026/network_connection.yml` - 6 confirmed C2/VPS-hop IPs
- `rules/caspian-raven-dec2026/process_creation.yml` - Word-spawned Plink reverse tunnel / cloudflared service install
- `rules/caspian-raven-dec2026/file_hashes.yml` - maldoc + EWS downloader (download.py) MD5s

**Caveat:** entire IOC set is single-vendor (Check Point Research); no
independent technical report with its own IOC table found as of publication.
`plink.exe`/`cloudflared` are legitimate signed tools abused by the actor —
rules key on parent-process + C2-destination patterns, not the binaries
themselves. Codex review passed (one regex boundary fix, one cloudflared
`contains|all` substring-matching-`uninstall` bug fixed).

### Mops Stealer — GitHub mass-repository distribution campaign (Dec 2026)

Socket Threat Research identified 3,560+ malicious GitHub repositories
across 350+ accounts (95% created in a 22-hour window Nov 24-25 2026)
distributing Mops Stealer, a Windows infostealer that steals browser
credentials, crypto wallets, Steam/Discord/Telegram sessions, VPN configs,
and — notably — copies the victim's `.claude`, `.codex` and `.gemini`
AI-coding-tool config folders. Lures impersonate game cheats, cracked
software, local AI tools, crypto bots and emulators. Cross-confirmed across
Socket, StepSecurity, AIR Security, f4n6, STEALINT, ThreatFox and
VirusTotal reporting on this and prior campaign waves since July 2026.

- `rules/mops-stealer-dec2026/dns_queries.yml` - 5 known C2 domains across all reported campaign waves
- `rules/mops-stealer-dec2026/network_connection.yml` - current C2/exfil IP
- `rules/mops-stealer-dec2026/file_hashes.yml` - 8 SHA-256 hashes (installer stub, lure ZIPs, plugin, loader)

**Caveat:** GitHub repo/account names are not durable IOCs — thousands of
forks existed and GitHub already removed the originals; C2 domains rotate
between waves (5 known since July 2026) and `mops[.]to` is already reported
inactive by ThreatFox. Codex review passed clean (two iterations).

### NemesIIS / CVE-2026-142748 — Microsoft IIS/ASP.NET unauthenticated RCE (Dec 2026)

Critical (CVSS 9.8) pre-auth RCE in .NET Framework's ASP.NET dynamic
compilation pipeline (.NET Framework 3.5/4.6.2-4.8.1 on Windows Server 2012-
2025; .NET 5+/Core not affected). A single crafted HTTP request escapes
compiler directives and runs code with the web app pool's privileges — on
Exchange OWA this reaches SYSTEM. Disclosed by Microsoft Dec 8, 2026 Patch
Tuesday; mass exploitation began within hours (GreyNoise, watchTowr,
Previdian, Defused). No confirmed threat actor attribution yet, though
GreyNoise ties some exploitation traffic to the "ARTEX AI offensive
framework" (see also `rules/artex-agentic-ai/`). Bitdefender confirmed at
least one real ransomware deployment (Mallox, running as SYSTEM) and
cryptojacking through this vulnerability, not just C2/recon.

- `rules/nemesiis/webserver.yml` - exploit request-path markers (fixed, non-random parts of the payload per Huntress — durable even as attacker IPs churn)
- `rules/nemesiis/process_creation.yml` - post-exploit process tree: w3wp.exe spawning enumeration/machineKey-harvesting commands, Cobalt Strike staging via encoded PowerShell, GodPotato privesc, and a cryptominer
- `rules/nemesiis/network_connection.yml` - 11 vendor-confirmed C2/stager/dropper IPs, cross-confirmed across Rapid7, Field Effect, Bitdefender, and Huntress (independently observed overlapping hosts)
- `rules/nemesiis/network_connection_recon.yml` - 20 lower-confidence exploitation-source IPs (Blackpoint APG) — expect fast churn, treat as scan evidence not confirmed compromise (level: medium, not critical)
- `rules/nemesiis/dns.yml` - 2 C2 domains (install.ps1 loader host, NukeRAT delivery via Alibaba OSS) per Huntress
- `rules/nemesiis/filehash.yml` - Mallox ransomware sample + secondary dropper (nvm.exe) hashes, per Bitdefender's published IOC file
- `rules/nemesiis/INDEX.md` - full plain-text IOC reference for this incident

**Sources:** [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet), [Rapid7](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/), [Field Effect](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748), [Bitdefender](https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748) + [their IOC file](https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis-iocs.csv), [Blackpoint Cyber APG](https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/), [GreyNoise tracker](https://viz.greynoise.io/articles/9a21fe84-83f8-4a15-a4b1-30baa011bce6).

**Caveat:** actively evolving as of publish — rules built from Dec 8-9 reporting only, recheck for new IOCs/variants as more vendors publish.

### Apereo CAS LLM-assisted SpEL injection campaign (Oct-Dec 2026)

CrowdStrike observed a single operator compromise three organizations running
Apereo CAS (open-source enterprise SSO) between Oct 4-9, 2026, via an
unauthenticated SpEL injection flaw with no CVE assigned at report time (fixed
in CAS 7.3.8.3, Sept 8 2026). A human-guided LLM agent drove the operator's
commands, getting measurably faster and more technically sophisticated across
each of the three intrusions. Exfiltrated ~9,000 TOTP seeds, Kerberos keytabs,
SAML/OAuth signing material, LAPS passwords and a wildcard TLS certificate
private key.

- `rules/apereo-cas-spel-dec2026/network_connection.yml` - C2 IP, 3 ports
- `rules/apereo-cas-spel-dec2026/file_event.yml` - LPE exploit binary hash + paths
- `rules/apereo-cas-spel-dec2026/cas_child_process.yml` - shells spawned by the CAS Java process; actor SSH-key/token strings

**Sources:** [CrowdStrike](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/)
(primary), cross-referenced against The Hacker News, Cybersecurity Dive and
Aviatrix Threat Research, all tracing to the same CrowdStrike blog - no
independent telemetry confirms these IOCs beyond CrowdStrike's own
investigation. Codex caught an overbroad `ParentCommandLine|contains: 'cas'`
match (would hit Cassandra and similar) and a logsource mismatch
(`product: windows` on a Linux-hosted campaign) on first pass; both fixed
and re-verified clean.

### Emperador ransomware - SystemKiller BYOVD tool (Dec 2026)

Symantec documented SystemKiller, a previously undocumented BYOVD tool used
by the Emperador ransomware operation (active since Aug 2026, 60+ claimed
victims, recently claimed a $80M-demand attack on Nestlé) to blind security
products from 30+ vendors in one step before running its Rust/ChaCha20
encryptor. It extends the public DefenderKiller PoC, loading a Microsoft-signed,
2011-dated kernel driver (`KSLDriver.sys`) to terminate processes via a
1,210-entry FNV-1a process-name hash table (138 resolved).

- `rules/emperador-systemkiller-dec2026/driver_load.yml` - KSLDriver.sys kernel load
- `rules/emperador-systemkiller-dec2026/service_creation.yml` - SystemKiller service install (EventID 7045)
- `rules/emperador-systemkiller-dec2026/systemkiller_execution.yml` - `--kill-svc` flag / process name

**Sources:** [Symantec](https://security.com/threat-intelligence/emperador-ransomware-pivots-to-affiliate)
(primary), cross-referenced against CyberScoop and BleepingComputer, both
reproducing Symantec's own research. **No file hashes are included in these
rules** - Symantec's blog states it published a hash table for the encryptor,
SystemKiller and KSLDriver.sys, but the values were not retrievable from any
accessible source during this research pass (the primary page sits behind a
CloudFront block that resisted automated access). Detection here is
filename/service-name/CLI-flag based only - audit against Symantec's own
published IOC table once you can access it directly. Codex caught a
nonstandard `category: service_creation` logsource (not in the Sigma
taxonomy) and a `ServiceName` field incorrectly attached to a driver_load
event; both fixed (split into a proper System-log/EventID-7045 rule) and
re-verified clean.

### LawfulRAT macOS RAT - TradingView lure (Dec 2026)

Jamf Threat Labs disclosed a new Rust-based macOS RAT/infostealer, found
undetected on VirusTotal, distributed as a disk image posing as TradingView
(`SystemInstall.app`). Persists via LaunchAgents, a `.zshrc` line, and global
Git hooks; connects to two Cloudflare-proxied relay domains over a WebSocket
tunnel with a separate channel for interactive remote desktop/browser
control.

- `rules/lawfulrat-macos-dec2026/dns_queries.yml` - relay domains
- `rules/lawfulrat-macos-dec2026/filehash.yml` - 5 SHA-256 hashes (disk image, agent binary + slices, keylogger helper)
- `rules/lawfulrat-macos-dec2026/persistence_artifacts.yml` - LaunchAgent/Application Support/Git hooks paths

**Sources:** [Jamf Threat Labs](https://www.jamf.com/blog/lawfulrat-macos-rat/) (primary),
[BleepingComputer](https://www.bleepingcomputer.com/news/security/new-macos-malware-hides-remote-access-behind-virtual-display/).
Single primary source, cross-referenced against 4 independent secondary
write-ups that all trace back to Jamf's own indicator set. Resolved Cloudflare
edge IPs (188.114.96.0, 188.114.97.0) are explicitly excluded per Jamf's own
caveat that they are shared/unreliable. Codex flagged nothing on first pass.

### ExtendThemes/Kubio WordPress plugin supply chain compromise (Dec 2026)

Attackers poisoned two ExtendThemes vendor notification feeds to inject an
unescaped XSS payload into the Kubio AI Page Builder dashboard (80,000+
installs; 7 sibling plugins share the flaw, ~225,000 installs combined, not
confirmed exploited). The payload creates visible rogue WordPress admins and
a second, cloaked hidden admin via a fake plugin + must-use plugin.

- `rules/extendthemes-kubio-dec2026/dns_queries.yml` - attacker C2 domain
- `rules/extendthemes-kubio-dec2026/proxy_requests.yml` - loader/C2 URL paths (anchored host regex)
- `rules/extendthemes-kubio-dec2026/filehash.yml` - 3 MD5 hashes (fake plugin ZIP + 2 PHP files)
- `rules/extendthemes-kubio-dec2026/file_artifacts.yml` - fake plugin + cloaking mu-plugin paths

**Sources:** [Wordfence](https://www.wordfence.com/blog/2026/12/extendthemes-supply-chain-compromise/) (primary),
cross-referenced against 4 independent secondary technical write-ups that all
reproduce the same Wordfence-sourced IOC set. ExtendThemes' own domains
(kubiobuilder.com, extendthemes.com) are the vendor's legitimate
infrastructure - excluded from the IOC list despite their feeds being
poisoned. Codex caught and fixed an overbroad `c-uri|contains` domain match
in `proxy_requests.yml` (replaced with an anchored regex) across two review
passes before it cleared.

### HashiCorp CI/CD bot account compromise (Dec 2026)

Two long-lived HashiCorp GitHub bot accounts (`hc-github-team-secure-vault-core`,
`hashibot-web`) were compromised on 5 Dec 2026 and used to push credential-stealing
GitHub Actions workflows/Go tests to 12 HashiCorp repos (Vault, Packer, Consul, the
AWS/Google/Azure/HCP Terraform providers, dev-portal), exfiltrating release-signing
keys, Signore signing-service credentials, an Artifactory token, a Terraform Registry
sync token, and a Vercel API token for developer.hashicorp.com.

- `rules/hashicorp-ci-compromise-dec2026/network_connection.yml` — primary exfil IP + test-POST VPS IP
- `rules/hashicorp-ci-compromise-dec2026/dns_queries.yml` — two localhost.run tunnel subdomains
- `rules/hashicorp-ci-compromise-dec2026/proxy_requests.yml` — webhook.site exact host + specific exfil UUID paths
- `rules/hashicorp-ci-compromise-dec2026/filehash.yml` — 5 SHA-256 hashes of malicious workflow YAML files (requires hash-enriched file telemetry)

**Sources:** [Aikido Security](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk) (primary),
[StepSecurity](https://www.stepsecurity.io/blog/hashicorp-ci-bot-compromise-timeline) (independent GitHub-metadata reconstruction),
[BleepingComputer](https://www.bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software/).
Network/domain/hash IOCs cross-sourced between Aikido and StepSecurity. HashiCorp's
own bulletin (per sxz.io secondary reporting) lists a largely non-overlapping set of
3 additional indicators (154.192.25.245, 84.75.40.249, euploading.com) that are
single-source and NOT included in the rules above — see the vault note. Several
malicious branches were still live in HashiCorp repos as of the last check (7 Dec
16:23 UTC) — active, unresolved incident. Codex review passed after one fix
(`product: null` removed from two logsources, webhook.site host match tightened
from `contains` to exact equality).

### NHN Cloud hypervisor breach — NVIDIA driver exploitation (Dec 2026)

South Korean cloud provider NHN Cloud confirmed hackers exploited NVIDIA GPU driver
vulnerabilities to breach containers in its Gwangju region (first intrusion ~29 Nov
2026), installing malware and communicating externally from some customer instances.

- `rules/nhn-cloud-hypervisor-breach-dec2026/network_connection.yml` — 2 attacker IPs
  published directly in NHN Cloud's customer breach notice

**Source:** [BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-exploit-nvidia-driver-flaws-in-nhn-cloud-hypervisor-breach/)
(reporting NHN Cloud's own customer notice). Single-source — not yet independently
cross-referenced. Exploited CVE among 5 disclosed Sep 2026 NVIDIA driver flaws is
unconfirmed by the vendor. Treat IOCs as a hunt lead, not a confirmed block list.
Codex review passed with no fixes needed.

### G.SKILL website malicious-download compromise (Dec 2026)

- `rules/gskill-website-compromise/` - four experimental rules covering the reported malicious-download/backdoor C2 hosts (DNS, proxy), the resolving IP (network_connection), and known file hashes/persistence artifacts (file_event).
- Original technical analysis: [BleepingComputer](https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/), published December 4, 2026 at 21:56:42 UTC, verified against its [21:57:58 UTC archive](https://web.archive.org/web/20261204215758/https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/). Second C2 domain, resolving IP, and file hashes added December 5, 2026, cross-referenced against an independent Reddit community technical report, ThreadLinqs, ThreatTicker, and PCMag.
- Caveats: `gskill.cfd`/`privatel11ayer.com` were originally single-source; the IP, second C2 domain, and file hashes are now cross-referenced across BleepingComputer, Reddit, ThreadLinqs, ThreatTicker, and PCMag. Subdomain coverage is defensive, not observed infrastructure. Legitimate G.SKILL/Twake infrastructure is excluded; the signed Twake launcher itself is unmodified. Hash matching requires hash-enriched EDR file-creation telemetry. No liveness checks or deployed SIEM tests were performed. Strict Sigma validation and independent Codex review passed on all four files with no fixes required.

### TeamCity CVE-2026-136858 - build agent impersonation (Dec 2026)

- `rules/teamcity-cve-2026-136858-dec2026/teamcity_build_agent_token_mismatch.yml` - TeamCity server log token mismatch with a non-empty authorization token; expected empty-token entries excluded.
- Sources: [JetBrains advisory](https://blog.jetbrains.com/teamcity/2026/12/cve-2026-136858/), [watchTowr exploitation confirmation](https://watchtowr.com/intelligence/jetbrains-teamcity-authentication-bypass-cve-2026-136858/).
- Detects a possible takeover attempt, not confirmed compromise. Requires collected TeamCity server logs. No attacker IPs, domains, or hashes were published in the reviewed sources. Strict Sigma validation and Codex review passed.

### SoftwareOK DeviceSync - expanded historical coverage (Dec 2026)

- `rules/softwareok-devicesync-dec2026/*.yml` - seven experimental rules covering DNS, proxy, C2 connections, installation artifacts, process execution, registry persistence, and hash-enriched file telemetry.
- Sources: [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/), [ASEC](https://asec.ahnlab.com/en/96827/).
- **Freshness correction:** published during the December 4 sweep in error. Microsoft's displayed December 2 date and December 3 02:34:26 UTC publication metadata are outside that sweep's last-12-hour window. This is an update to the existing SoftwareOK campaign, not a newly disclosed incident.
- Overlaps the November `softwareok-qdir-desktopok` rules below. Deduplicate alerts before enabling both sets. Microsoft-only later-stage endpoints were excluded from network rules. Infrastructure liveness and deployed SIEM behavior were not tested. Codex flagged registry-hive scope, fixed before the clean re-review; strict Sigma validation passed.

### Lunex Stealer — ThreatDown JScript Delivery Chain (Dec 2026)

ThreatDown (Malwarebytes) disclosed a new delivery chain for the Lunex
infostealer/MaaS platform targeting European hospitality firms: an obfuscated
JScript dropper → PowerShell stager → loader → encrypted DLL → final stealer,
which installs a fake "Google Translate" v2.0.15 Chrome/Edge extension with a
PowerShell-based Native Messaging Host (`com.lunex.explorer`) for persistent
remote browser control, and resolves its C2 via an Ethereum smart contract
(EtherHiding).

- `rules/lunex-stealer-dec2026/dns_queries.yml` — C2 domain `rlxms[.]com`
- `rules/lunex-stealer-dec2026/network_connection.yml` — C2 IP `194.165.16[.]55`
- `rules/lunex-stealer-dec2026/file_event_hashes.yml` — 8 SHA-256 hashes across the delivery chain
- `rules/lunex-stealer-dec2026/registry_persistence.yml` — malicious Native Messaging Host registration
- `rules/lunex-stealer-dec2026/debug_log_artifact.yml` — Lunex debug log file artifact

**Sources:** [ThreatDown](https://www.threatdown.com/blog/lunex-stealer/) (primary),
[The Hacker News](https://thehackernews.com/2026/12/lunex-stealer-targets-european.html),
[Threadlinqs intel card](https://intel.threadlinqs.com/threat/TL-2026-7413).
Note: C2 domain/IP corroborated by only one secondary aggregator beyond
ThreatDown's own report — re-verify liveness before deploying.

### Entra ID Rogue Device Registration Campaign — Huntress (Dec 2026)

Huntress MDR tracked a November 2026 device-code phishing campaign that
registers rogue Windows devices in victim Microsoft Entra ID tenants to
obtain persistent Primary Refresh Tokens (survives password resets): 468
device registrations across 326 identities in 305 organizations, all
reporting OS build `10.0.19041.928` (the default ROADtools build string) and
many following a `MH-` + 16-hex-character naming pattern. This is identity/
audit-log telemetry, not malware — no file hashes or C2 infrastructure were
published.

- `rules/entra-rogue-device-registration-dec2026/device_registration_pattern.yml` — `MH-` + 16-hex device name pattern on device registration
- `rules/entra-rogue-device-registration-dec2026/device_build_string.yml` — ROADtools default build string (requires correlation, not standalone-alertable)

**Sources:** [Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations) (primary),
[BleepingComputer](https://www.bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants/).
Separate campaign from the previously-covered MadApe device-code phishing kit
(different actor infrastructure and attack stage) — see the vault reference
note for disambiguation.

### Neural Override — AI-Powered Telegram RAT (Dec 2026)

Unit 42 (Palo Alto Networks) tracked 6 successive builds of Neural Override, a
Python-based Windows RAT controlled via Telegram, over roughly one month
(2026-07-08 to ~2026-08-08). Its standout feature is an `autopilot_loop()` that
fires every 300 seconds, sends host telemetry to the OpenRouter API (free-tier
LLM access, Ukrainian-language prompt), and autonomously executes whatever
attack plan the model returns — ransomware, DDoS, credential theft, persistence,
and an unconfirmed SCADA/Modbus tasking module (`scada_commander.py` was never
recovered). Capability count jumped from 19 to 61 in under 24 hours, which
Unit 42 attributes to likely AI-assisted code generation.

- `rules/neural-override/file_event.yml` - 6 SHA-256 hashes across all tracked builds
- `rules/neural-override/process_creation.yml` - SystemHelper.exe execution, scheduled task creation, SCADA module invocation
- `rules/neural-override/registry_event.yml` - HKCU Run key persistence
- `rules/neural-override/proxy.yml` - Telegram webhook path (manybot.io, specific bot ID)

**Sources:** [Unit 42](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)
(primary), [Unit 42 companion IOC file](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-09-15-Neural-Override-AI-Orchestrated-RAT.txt).

**Caveats:** single primary-research source (secondary outlets republished Unit 42's
findings, none did independent analysis). The `192.168.1.0/24` Modbus scan target is a
generic hardcoded placeholder, not a hunting indicator. `openrouter.ai` is legitimate,
abused infrastructure — not blocklisted, only noted as behavioral context alongside the
Telegram C2 pairing per Unit 42's own recommendation.

### DevGating PyPI Supply Chain Campaign (Dec 2026)

Island.io research (Dec 2, 2026) on an active PyPI supply-chain malware campaign,
active since Sept 25, 2026 across 4 waves / 8 packages (mailreader/confext,
colook/basic-crypt, resion/pafex, webreader/pafer). Front package `mailreader`
shipped version 2.7.2 on Dec 1, 2026 with the payload still intact. Payload decrypts
only inside a process with `requests` already loaded (anti-sandbox "DevGating"
technique), persists via a `.pth` file in site-packages, and uses serverless C2 on
abused third-party SaaS (a public npoint.io JSON bin, two specific Supabase edge
function subdomains).

- `rules/devgating/file_event.yml` - .pth/launcher persistence artifacts + lock/stager files
- `rules/devgating/network_connection.yml` - 2 rules: full-path C2 match (proxy) + exact C2 subdomain match (network_connection)
- `rules/devgating/filehash.yml` - 12 SHA-256 hashes across all 4 waves' package files
- `rules/devgating/process_creation.yml` - pip install of any of the 8 campaign package names

**Sources:** [Island.io (primary)](https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer),
corroborated by [Corgea Research](https://corgea.com/research/devgating-mailreader-confext-colook-basic-crypt-pypi-pth-malware-december-2026),
[Infosecurity Magazine](https://www.infosecurity-magazine.com/news/devgating-pypi-malware-devs/).

**Caveat:** `api.npoint.io` and `*.supabase.co` are shared legitimate SaaS platforms -
network rules match only the exact confirmed paths/subdomains, never the bare domains.
Package-name process_creation rule can false-positive on unrelated internal modules
sharing a generic name (mailreader, confext, colook, resion, webreader) - verify the
install resolved against the public PyPI index before treating as confirmed.

### CookieMorpher - StaticVPN masquerade campaign (Dec 2026)

- `rules/cookiemorpher/dns_queries.yml` - exact reported DNS names
- `rules/cookiemorpher/proxy_requests.yml` - reported hosts AND deployment/sync paths
- `rules/cookiemorpher/file_event.yml` - 3 SHA-256 values, requires hash-enriched EDR
- `rules/cookiemorpher/process_creation.yml` - PSAG loader/task/firewall command artifacts

**Source:** [ThreatLocker, December 2, 2026](https://www.threatlocker.com/blog/threatlocker-threat-intelligence-discovers-unknown-malware-cookiemorpher).

**Caveats:** single-source indicators, no independent sample or current-domain validation. Polymorphism limits hash recall. No confirmed legitimate-vendor supply-chain compromise. The process rule does not detect the in-memory AMSI patch itself. Audit telemetry fields before deployment.

### Cairn Bedrock Credential-Theft Campaign — Perplexity (Dec 2026)

Perplexity disclosed a two-week (Oct 24 - Nov 8, 2026) autonomous AI agent campaign,
built on the open-source Cairn harness, that tried to steal AWS/Bedrock credentials
from Perplexity and two unnamed companies. Perplexity's controls held; the other two
victims were breached via a leaked git-history OAuth credential and an exposed demo
management API. Distinct from the earlier Cairn/MONAI Label university intrusions
(different operator, infra, victims, timeframe).

- `rules/cairn-bedrock-perplexity/dns.yml` - 3 disposable-email domains (exact + subdomain)
- `rules/cairn-bedrock-perplexity/network_connection.yml` - 6 campaign IPs (IPv4 + IPv6)

**Sources:** [Perplexity's own incident report](https://www.perplexity.ai/hub/blog/how-perplexity-defended-against-an-autonomous-ai-attacker) (primary, single source for the IOC list).

**Caveat:** single source (vendor's own IR report) for the specific IOCs; narrative
corroborated by TechCrunch/BleepingComputer/SCWorld but not the indicator list itself.
No file hashes (credential-theft recon campaign, not a payload drop). One IP
(`35.73.178.124`) flagged by the source as possibly shared cloud egress.

### UNC6671 / BlackFile — Chrome browser implant (Sep 2026 analysis)

A Chrome extension masquerading as "Google Chrome" tied to UNC6671's (BlackFile)
known `oskeysetup[.]com` AiTM infrastructure. Gives an operator a persistent
seat inside a victim's already-authenticated browser post-vishing: full
DevTools Protocol control (navigate/click/type/screenshot/arbitrary JS),
cookie theft via `Network.getAllCookies` (bypasses `HttpOnly`), a navigation-
surviving keylogger with clipboard capture, localStorage/sessionStorage/
IndexedDB exfiltration, and camera/QR capture aimed at TOTP enrollment
secrets. Analyzed statically (builds 1.6.111/1.6.112), never run live or
connected to its C2 — capability inference, not confirmed operator tasking.

- `rules/unc6671-browser-implant/dns.yml` - C2 domains (exact + subdomain)
- `rules/unc6671-browser-implant/network_connection.yml` - C2 IP
- `rules/unc6671-browser-implant/filehash.yml` - 10 SHA-256 hashes (CRX/ZIP packages + individual component files)

**Sources:** [Kevin Pham / deoxy.net, "Inside UNC6671's Browser Implant"](https://deoxy.net/blog/inside-unc6671s-browser-implant/) (primary, single source).

**Caveat:** single source. Static analysis only — the extension was never
loaded or connected to its C2, so the operational use of each capability is
inferred from code, not observed live. Domains/IP are perishable per the
group's established pattern of fast infrastructure rotation.

### CyberStrikeAI — AI-assisted ISP intrusion (Dec 2026)

Microsoft Threat Intelligence documented an AI-assisted intrusion at an unnamed
internet service provider: a Linux server running a custom PHP application was
compromised, subscriber records (phone numbers, account IDs, addresses) were
queried within ~7 minutes, and PHP web shells were uploaded to three peer
servers within 13 minutes. Microsoft linked the operation's infrastructure to a
self-hosted CyberStrikeAI penetration-testing console; AI-assisted orchestration
likely accelerated the operation's credential/route iteration, though Microsoft
stops short of claiming full autonomy. The operator has since swapped the
CyberStrikeAI console for a rebranded ARTEX build ("Hounded") on the same infra.

- `rules/cyberstrikeai-isp/dns.yml` - CyberStrikeAI console domain (exact + subdomain)
- `rules/cyberstrikeai-isp/network_connection.yml` - console IP + relay/download IP
- `rules/cyberstrikeai-isp/file_event.yml` - 1 SHA-256 PHP web shell hash

**Sources:** [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) (primary), [The Hacker News](https://thehackernews.com/2026/12/microsoft-details-ai-assisted-isp.html).

**Caveat:** single primary source (Microsoft); all other coverage cites the
same blog. No IOCs published for the successor "Hounded"/ARTEX console on the
same infrastructure. Seven other intrusions Microsoft called out with similar
behavioral patterns have no shared/published infrastructure and are excluded
from this rule set.

### Protopterus — Azerbaijani civil society Windows spyware (Dec 2026)

Citizen Lab (Report 196) and Access Now, with Qurium's DIE Project, documented Protopterus, a previously undocumented C++ Windows RAT/spyware used in a multi-year spear-phishing campaign against Azerbaijani civil society — confirmed targets include the exiled KharCenter think tank, journalist Samira Gasimli, and a political prisoner's spouse. Capabilities: keylogging, clipboard theft, screen capture, file theft, and (2026 build) audio recording, delivered via password-protected archives and a VBS/PowerShell loader chain. Attributed with medium confidence to an Azerbaijani government-linked actor.

- `rules/protopterus-azerbaijan-spyware/dns.yml` - known C2/staging domains (exact + subdomain)
- `rules/protopterus-azerbaijan-spyware/proxy.yml` - HTTPS POST to known C2 check-in/exfil endpoints, gated on domain match
- `rules/protopterus-azerbaijan-spyware/file_event.yml` - 3 SHA-256 sample hashes + `%TEMP%\edge_diagnostics` staging path

**Sources:** [Citizen Lab](https://citizenlab.ca/research/surfacing-malware-targeting-azerbaijani-civil-society) (primary), [Access Now](https://accessnow.org/azerbaijan-malware-tech-report) (primary, IOC appendix), [The Hacker News](https://thehackernews.com/2026/12/new-protopterus-windows-spyware-found.html).

**Caveat:** small, highly-targeted victim set (3 confirmed cases) - this is a surveillance operation, not a mass campaign. C2 is Cloudflare-fronted; never blocklist Cloudflare itself, only the specific attacker-registered domains.

### TZRat — Android screen-streaming RAT (Dec 2026)

ESET Research disclosed TZRat, a financially-motivated Android RAT (Romania, UAE) that abuses Accessibility Services to silently enable Developer Options and self-pair wireless ADB debugging, then drops `scrcpy` to stream the victim's screen with no consent prompt or cast icon. 100+ C2 commands including lock-screen PIN/pattern capture and replay. Attributed with medium confidence to a Chinese-speaking group; possible (unconfirmed) infrastructure overlap with the DarkSword iOS exploit chain.

- `rules/tzrat-android-rat/dns.yml` - known C2 domains
- `rules/tzrat-android-rat/network_connection.yml` - known C2 IPs (3 Cloudflare-fronted, flagged in falsepositives)
- `rules/tzrat-android-rat/file_event.yml` - 2 SHA-1 sample hashes (ESET published no SHA-256)

**Sources:** [ESET WeLiveSecurity](https://www.eset.com/blog/en/research/silent-takeover-new-android-malware-secretly-streams-screens) (primary, full IOC list), [Help Net Security](https://www.helpnetsecurity.com/2026/12/01/eset-tzrat-android-malware).

**Caveat:** on-device compromise indicator is a paired wireless-debugging device named `tz-admin@android` under Developer Options - not expressible as a network/file Sigma rule but worth adding to your mobile EDR/MDM hunt playbook directly.

### WP Rocket CVE-2026-125812 mass RCE exploitation (Dec 2026)

Critical (CVSS 9.8) unauthenticated RCE in the WP Rocket WordPress caching plugin (5.6M+ installs, versions before 3.24.2), actively exploited since Nov 25, 2026 by multiple independent attacker clusters via the `rocket_beacon` AJAX endpoint. Patching does not remove previously planted webshells.

- `rules/wp-rocket-cve-2026-125812/webserver.yml` - `rocket_beacon` exploitation pattern + Patchstack's top-10 attacker IPs
- `rules/wp-rocket-cve-2026-125812/file_event.yml` - webshell path pattern in WP Rocket's config/upload directories (no payload hash exists - payloads are fetched live)

**Sources:** [Patchstack](https://patchstack.com/articles/critical-wp-rocket-rce-cve-2026-125812-under-active-attack/) (primary, IOC list), [BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-exploit-critical-wordpress-wp-rocket-flaw-to-breach-sites/).

**Caveat:** the attacker IP list is a one-week snapshot from an ongoing campaign with a rotating residential proxy pool - absence proves nothing, and addresses may be reassigned to legitimate use later.

### MadApe — Microsoft 365 Device Code phishing kit (Nov 2026)

Group-IB uncovered MadApe, a previously undocumented Device Code phishing kit. Business-themed PDF lures (9 languages) lead through SharePoint/OneDrive/Teams/Adobe/DocuSign-themed redirect pages — some gated behind a custom anti-analysis human-verification challenge — to a phishing page that displays a real Microsoft Device Code and walks the victim through completing OAuth device-code auth on Microsoft's own legitimate `devicelogin` portal, stealing the resulting token without ever touching a password. 155 root domains identified (97 with active phishing components), mostly bulk-registered via Dynadot.

- `rules/madape-device-code-phishing/dns.yml` - 154 known root domains (exact + subdomain)
- `rules/madape-device-code-phishing/proxy.yml` - `/api/code/entered` + `/api/code/status/` backend fingerprint (2 rules: domain-correlated and path-only hunting)
- `rules/madape-device-code-phishing/file_event.yml` - 40 SHA-1 hashes of PDF lure attachments

**Sources:** [Group-IB](https://www.group-ib.com/blog/madape-microsoft-device-code-phishing-kit/) (primary), [Help Net Security](https://www.helpnetsecurity.com/2026/11/30/madape-phishing-kit-microsoft-365-device-code/), [Expert Insights](https://expertinsights.com/news/madape-phishing-abuses-microsoft-sign-in-to-steal-account-tokens).

**Caveat:** domains in this fast-moving, bulk-registered cluster rotate and go stale quickly - verify liveness before blocking. `microsoft.com/devicelogin` is Microsoft's own legitimate infrastructure being abused, not an indicator - never blocklist it, only use it as a correlation signal. The 154 domains listed are what Group-IB's blog explicitly enumerated, not their full internal 155-domain dataset.

### Godfather Tech (教父科技) Android fraud RAT/overlay toolkit (Nov 2026)

CloudSEK found an exposed development workspace (mirrored on two hosts) belonging to a Telegram seller, "Godfather Tech" — distinct from the older 2022 "GodFather" Android banking trojan. The commercial RAT/overlay toolkit is built on the leaked "Flying Eagle" codebase and resold under six brand names, impersonating 182 banks (56 countries) and 38 crypto/payment platforms via fake-screen overlays to steal logins, OTPs and seed phrases, with anti-uninstall, icon-hiding, and an "AI financial analysis" feature that forwards victim SMS to an LLM to prioritize wealthy targets.

- `rules/godfather-tech-android-fraud/dns.yml` - C2/panel/lure domains (10 roots + subdomains), rival "China Dragon C2" infra explicitly excluded
- `rules/godfather-tech-android-fraud/network_connection.yml` - the two exposed dev-workspace IPs
- `rules/godfather-tech-android-fraud/file_event.yml` - 12 SHA-256 hashes of RAT/panel artifacts

**Sources:** [CloudSEK](https://www.cloudsek.com/blog/182-banks-38-crypto-platforms-one-toolkit-the-godfather-tech-android-fraud-arsenal) (primary), [The Hacker News](https://thehackernews.com/2026/11/android-malware-targets-182-banks-and.html), [ThreadLinqs TL-2026-7063](https://intel.threadlinqs.com/threat/TL-2026-7063).

**Caveat:** bank/crypto brand catalogue is impersonation-capability only, not confirmed breaches of those institutions. Rival "China Dragon C2" infrastructure (a2.xlopz[.]cn, 103.43.11[.]143), captured during the seller's own attempted intrusion into a competitor's panel, is explicitly excluded per CloudSEK's own attribution statement — not Godfather Tech infrastructure.

### obfuscator.tools backdoored PHP obfuscation service (Nov 2026)

Free web-based PHP obfuscation tool `obfuscator[.]tools` injects a hidden
backdoor into code run through its "Legacy STT" option: it beacons the
infected page's full URL to a C2 collection endpoint, and exposes an
unauthenticated remote file-fetch-and-write primitive (GET params `mrz` +
`file`) that plants an arbitrary webshell as `mrz.php`. Reported by SANS
Internet Storm Center (Johannes Ullrich, credit Patrick Scholing of
DNSBunker.org), 2026-11-29.

- `rules/obfuscator-tools-backdoor/dns.yml` - C2 domain siyahi[.]top (exact + subdomain)
- `rules/obfuscator-tools-backdoor/webserver.yml` - `mrz`+`file` GET parameter co-occurrence (backdoor trigger)
- `rules/obfuscator-tools-backdoor/file_event.yml` - creation of `mrz.php`

**Sources:** [SANS ISC](https://isc.sans.edu/diary/33556), [ThreadLinqs TL-2026-7048](https://intel.threadlinqs.com/threat/TL-2026-7048).

**Caveat:** single primary source (SANS ISC); other outlets republished the
same findings without independent confirmation. Only the "Legacy STT" option
on the tool was confirmed malicious - other obfuscation modes on the same
site were not assessed. C2 domain `siyahi.top` is reported as a compromised
third-party site, not attacker-registered infra, so it may be reclaimed/
cleaned up by its real owner - verify it's still live before relying on it
for blocking.

### PharmaCare ClickFix / CNCMachineRMS compromise (Nov 2026)

ClickFix campaign impersonating a "PharmaCare Coverage Guide," sent from
hijacked genuine email accounts at two B.C. health-benefits providers
(Healthcare Benefit Trust, Pacific Blue Cross), delivering the CNCMachineRMS
RAT via a fake Cloudflare-check clipboard-paste lure. Reported by researcher
Dragos Ruiu, analysis dated 2026-11-27, providers named 2026-11-29.

- `rules/pharmacare-clickfix-cncmachinerms/dns.yml` - 5 campaign domains
- `rules/pharmacare-clickfix-cncmachinerms/proxy.yml` - same domains, anchored regex for proxy/HTTP logs
- `rules/pharmacare-clickfix-cncmachinerms/process_creation.yml` - generic ClickFix Run-dialog execution pattern (no family-specific hash published for this chain)

**Sources:** [PrivacyAffairs](https://www.privacyaffairs.com/fake-pharmacare-guide-malware/), [cyber.hendryadrian.com](https://cyber.hendryadrian.com/article/20339/researcher-says-fake-pharmacare-guide-emails-used-hijacked-b-c-benefits-accounts-to-deliver-malware).

**Caveat:** single-source IOC list, not yet independently corroborated by a second researcher. Neither named provider has confirmed the account-hijack vector. CNCMachineRMS is a known RAT family also used in unrelated ROMULUS and BabaDeda delivery chains - this entry covers only the PharmaCare-lure domains, not those other campaigns' infrastructure.

### BabidiGhost - Metabase mass takeover via jailbroken AI agent (Nov 2026)

French-speaking operator used a jailbroken AI agent to take super-admin
control of 1,093 of 19,979 targeted internet-exposed Metabase servers,
breaching public bodies in France/Belgium and a UN office in Kenya
(SOCRadar, follow-up report 2026-11-27 covering Oct 16 - Nov 25 activity on
a second recovered evidence server). No zero-day used - exposure + weak
credentials only.

- `rules/babidighost-metabase-takeover/network_connection.yml` - 5 C2/staging IPs + actor VPS /22 range (paired with beacon ports)
- `rules/babidighost-metabase-takeover/webserver.yml` - generic Metabase admin-API request pattern (level: low - CVE IDs referenced are actor-claimed, not SOCRadar-validated)

**Sources:** [SOCRadar (second evidence server)](https://socradar.io/blog/babidighost-metabase-takeovers/), [SOCRadar (original report)](https://socradar.io/blog/babidighost-ai-augmented-cybercrime/).

**Caveat:** SOCRadar states the AI agent itself fabricated some results in its own self-reported logs, and explicitly has not validated the CVE IDs the actor's files reference. The IP-based IOCs come from SOCRadar's independent server-side observation, not the agent's self-reporting, but treat this case's narrative claims with extra caution regardless. The `/22` CIDR is a shared VPS range - only the 5 explicit IPs plus matching beacon ports are solid indicators.

### SoftwareOK Q-Dir/DesktopOK - trojanized installer supply chain RAT (Nov 2026)

Installers for two popular free Windows utilities, Q-Dir and DesktopOK,
distributed from the official SoftwareOK website were tampered with to
silently install a Python-based RAT alongside the legitimate program
(AhnLab ASEC, disclosed 2026-11-26). Affected both fresh downloads and the
self-update path of already-installed copies.

- `rules/softwareok-qdir-desktopok/dns.yml` - payload-hosting domain (c1a2.top)
- `rules/softwareok-qdir-desktopok/network_connection.yml` - RAT C2 IP:port
- `rules/softwareok-qdir-desktopok/filehash.yml` - 5 SHA-256 hashes of trojanized installers

**Sources:** [ASEC](https://asec.ahnlab.com/en/96827/), [The Hacker News](https://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html).

**Caveat:** single primary technical source (ASEC); other write-ups are
derivative of the same dataset. Root cause of the distribution-channel
compromise is unconfirmed - if SoftwareOK's infrastructure is still
compromised, expect new hashes/C2 to appear.

### PolinRider - DPRK GitHub supply chain worm, Nov 2026 update

Self-spreading worm that steals a developer's Git/GitHub credentials and uses
them to force-push its loader into every repo the victim can write to. Named by
OpenSourceMalware in March 2026 (unconfirmed DPRK/Lazarus attribution). This
entry covers the Nov 2026 update: C2 server moved to a new IP on Nov 25, 2026,
plus a fresh npm poisoning wave and new recruiter-phishing/VS Code auto-run
domains.

- `rules/polinrider/network_connection.yml` - 21 rented C2 server IPs, dated by active window
- `rules/polinrider/dns.yml` - recruiter phishing domains (AccuraSoftHire, HuntRole) + exact-match Vercel-hosted download hosts
- `rules/polinrider/filehash.yml` - 9 SHA-256 hashes (loader, stealer, fake fonts, extension package)
- `rules/polinrider/file_event.yml` - persistence filenames and fake camera-driver installers

**Sources:** [ThreatDefence](https://threatdefence.com/article/polinrider-north-korea-github-npm-malware-hunting), [Apiiro](https://apiiro.com/blog/polinrider-north-korea-worm-forged-github-commits), [OpenSourceMalware](https://github.com/OpenSourceMalware/PolinRider), [Socket.dev](https://socket.dev/blog/polinrider-github-packagist).

**Caveat:** attribution to DPRK is a working hypothesis (OpenSourceMalware/Socket), not government-confirmed. C2 IPs are rented hosting that rotates every 1-3 weeks - match against the dated active window, not as a static blocklist. This is a related but distinct campaign from the PolinRider hash rule already in the `ghostaction` entry below (different sample set, different research pass) - do not assume the two overlap.

### SYS010 - SYS01 malvertising reload targeting Meta Business accounts (Nov 2026)

Second major version of the SYS01 Facebook/Meta credential-theft campaign.
Meta ads for fake "Wallpaper Engine"/"Live Wallpapers" apps deliver a PHP
loader that forces Chrome/Firefox/Edge to install a malicious extension via
abused enterprise browser-management features (Google admin console
enrollment, Firefox ExtensionSettings policy, Windows MDM enrollment). The
Chrome extension can also read and permanently delete Gmail/Outlook messages
to hide MFA codes and account-takeover alerts.

- `rules/sys010/dns.yml` - 22 attacker domains across hosting/loader-C2/installer-C2/extension-C2 tiers
- `rules/sys010/filehash.yml` - 5 SHA-256 hashes (decoy ZIPs, Chrome/Firefox extension packages)
- `rules/sys010/process_creation.yml` - PHP loader scheduled-task execution (wscript.exe/php.vbs, php.exe/bootstrap.php or base.php)

**Sources:** [Bitdefender Labs](https://www.bitdefender.com/en-us/blog/labs/sys010-reloaded-malvertising-campaign-targeting-meta-business-accounts), [BleepingComputer](https://www.bleepingcomputer.com/news/security/sys010-malware-abuses-browser-management-to-spy-on-gmail-outlook/).

**Caveat:** single primary source (Bitdefender's own research); other outlets re-report the same findings rather than independently verifying the IOCs. All domains are exact-match attacker infrastructure, not shared hosting - no subdomain wildcarding was needed or used.

### ARTEX agentic AI offensive framework - multi-actor campaign (Oct-Nov 2026)

Multiple actors (Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, Salt Typhoon) abusing ARTEX, an autonomous AI pentesting/offensive framework, per FBI FLASH and Microsoft reporting. Supplements the earlier `connectwise-skykick-artex` entry below with broader multi-actor C2/DNS/proxy indicators.

- `rules/artex-agentic-ai/network_connection.yml` - C2/server IPs (Storm-3358, South Korea financial campaign), split by confidence
- `rules/artex-agentic-ai/dns.yml` - `xcai.pro`, `nginxmysql.com` (exact + subdomain)
- `rules/artex-agentic-ai/proxy.yml` - `artex-enrich/*` and `norma/*` user-agent strings
- `rules/artex-agentic-ai/process_creation.yml` - web server process spawning a shell (webshell behavioral artifact)

**Sources:** [FBI FLASH](https://www.ic3.gov/CSA/2026/261113.pdf), [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/), [Mandiant/GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks).

**Caveat:** several IOCs (WISP C2 nodes, South Korea proxy IPs, `xcai.pro`, `nginxmysql.com`) are single-sourced, marked low-confidence in rule descriptions. A previously circulated `aar.gandhibludtric[.]com` lead was checked and excluded - it belongs to an unrelated, older Darktrace article with no ARTEX connection.

### GT13 - Check Point Security Management Server intrusion campaign (Nov 2026)

Two rule folders cover overlapping aspects of this campaign from separate research passes: `gt13-checkpoint-smcompromise` (earlier, DNS-focused) and `gt13-checkpoint-hfs` (this pass, host-based). Not yet deduplicated into one.

- `rules/gt13-checkpoint-hfs/file_event_persistence.yml` - `/etc/ld.so.preload` + `/usr/lib/.libproc.so` persistence artifact
- `rules/gt13-checkpoint-hfs/process_creation_attacker_tooling.yml` - named attacker scripts (comb.py, ssh_comb.py, ssh_spray.py, spray_portal.py, exploit.py)
- `rules/gt13-checkpoint-hfs/file_event_ssh_authorized_keys.yml` - SSH key appended to `/root/.ssh/authorized_keys`

**Sources:** [GreyNoise](https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign), [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-gt13-ai-driven-checkpoint-management-compr/).

**Caveat:** attacker source IPs were deliberately excluded as indicators - they're ExpressVPN egress nodes or already-compromised victim devices, not attacker-owned infrastructure.

### PAN-OS Fragnesia + PHP2Shell root chain (Nov 2026, 25 firewalls rooted)

Chained PHP2Shell (CVE-2026-109618/109619) unauthenticated RCE with Fragnesia (CVE-2026-46300) Linux kernel LPE to root PAN-OS management interfaces exposed to the internet. Attributed by Unit42 to CL-UNK-1280 (China-nexus).

- `rules/panos-fragnesia-php2shell/network_connection.yml` - attacker VPS 130.94.67[.]235 (AS154177, Tokyo), ports 8080/23522
- `rules/panos-fragnesia-php2shell/file_event.yml` - `/unauth/php/change_password.php` webshell path, `.panops` persistence dir
- `rules/panos-fragnesia-php2shell/process_creation.yml` - web-server account invoking `su`, `iox` tunnel binary execution
- `rules/panos-fragnesia-php2shell/webserver.yml` - oversized multipart POST signature of the PHP2Shell exploit request

**Sources:** [Palo Alto Networks advisory PAN-SA-2026-0015](https://security.paloaltonetworks.com/PAN-SA-2026-0015), [hunt.io](https://hunt.io/blog/inside-the-php2shell-arsenal), [threadlinqs](https://intel.threadlinqs.com/threat/TL-2026-6841).

**Caveat:** a circulating domain list (`ad-track[.]live`, `cdn[.]gotoiphone[.]com`, etc.) from an f5.com bulletin was checked and excluded - it cites an unrelated CVE and a JNDI/EL-injection URL pattern that doesn't match this exploit chain; looks templated/misattributed.

### NuGet fake job assessment campaign - .NET developer supply chain (Nov 2026)

Unattributed operation (July-Nov 2026) hid malicious code in 13 NuGet packages and 6 npm packages distributed via fake Windows .NET take-home job assessments, staging an `osk.exe`/`OskSupport.dll` DLL side-load and a build-time MSBuild stager, plus a ClickFix lure hosted on GitHub Pages. Disclosed by Socket.

- `rules/nuget-fake-job-assessment/dns.yml` - ClickFix payload host `cloudservicebase.ddns.net` (exact + subdomain)
- `rules/nuget-fake-job-assessment/proxy.yml` - same host over HTTP, the ClickFix page on `figma-share.github.io`, and the fake-CVE-patch payload path
- `rules/nuget-fake-job-assessment/file_event.yml` - `osk.exe`/`OskSupport.dll` written outside System32, `%TEMP%\Launcher.exe`
- `rules/nuget-fake-job-assessment/process_creation.yml` - MSBuild-spawned stager execution, hidden `osk.exe` launch outside the normal Ease-of-Access path

**Sources:** [Socket](https://socket.dev/blog/malicious-nuget-packages-fake-job-assessments), [Dark Reading](https://www.darkreading.com/threat-intelligence/attackers-net-developers-poisoned-job-assessments).

**Caveat:** no victim count established; the ClickFix domain and its resolved VPS IP are a single point-in-time observation (Aug 29, 2026) and did not resolve during Socket's analysis - treat as possibly dormant/reactivated. Not attributed to a named actor.

### Vates Xen Orchestra auth-bypass exploitation - VSA-2026-062 / CVE-2026-133469 (Nov 2026)

Unauthenticated authentication-bypass flaw in Xen Orchestra/XCP-ng, actively exploited to forge admin sessions via a crafted empty-JSON-object auth token. Vates published concrete attacker infrastructure, added to CISA KEV Nov 25, 2026.

- `rules/vates-xen-orchestra-vsa2026-062/network_connection.yml` - attacker VPS `91.211.251.112:8001` (flagged RedLine Stealer C2 on VirusTotal) and Tor onion C2
- `rules/vates-xen-orchestra-vsa2026-062/webserver.yml` - the exact exploited auth-token cookie value (`j:%7B%7D` / `j:{}`)
- `rules/vates-xen-orchestra-vsa2026-062/file_event.yml` - post-exploitation cron persistence and hidden root dotfiles (`zz-ustar*`, `.ustar5`, `.ustar6`)

**Sources:** [The Hacker News](https://thehackernews.com/2026/11/hackers-exploit-critical-xen-orchestra.html), [BleepingComputer](https://bleepingcomputer.com/news/security/critical-xen-orchestra-auth-bypass-flaw-exploited-to-hijack-vm-servers), [Vates advisory VSA-2026-062](https://docs.vates.tech/security-advisories/advisories/2026/vates-sa-2026-062/).

**Caveat:** IOC set is vendor-published (Vates) and propagated by news outlets rather than independently cross-verified by a second research team. The source IP has unrelated history as a RedLine Stealer C2, so it may be shared/rotated infrastructure.

### Cairn - MONAI Label university intrusions (Nov 20, 2026 disclosure)

- `rules/cairn-monai-label/network_connection.yml` - exact match on two historical IPs, either endpoint

**Sources:** [Amazon Threat Intelligence](https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/), [MONAI Label advisory](https://github.com/Project-MONAI/MONAILabel/security/advisories/GHSA-qc22-rmgc-vg94).

**Caveat:** IP associations are single-source AWS records dated September 8-10, 2026; individual roles and traffic direction are unspecified. The MONAI advisory corroborates the flaw, not the IPs. No current liveness or maliciousness verified. Historical hunting leads only, not automatic blocklist entries. Gambit's separate retail campaign is excluded.

### ARMORY CASTLE - vCenter CVE-2026-123890 campaign (Nov 2026)

- `rules/armory-castle-vcenter/network_connection.yml` - 11 suspected obfuscation-network IPs, either endpoint
- `rules/armory-castle-vcenter/file_event.yml` - LAZYBONES path and BONESAW signer-extraction artifacts
- `rules/armory-castle-vcenter/process_creation.yml` - observed BEARBONES temporary SSH listener execution

**Sources:** [GTIG/Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/armory-castle-exploits-vsphere), [Broadcom advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495).

**Caveat:** all campaign IOCs are single-source GTIG observations. Broadcom confirms the vulnerability, not the indicators. IPs may be compromised third-party infrastructure, not attacker-owned C2. Historical, experimental hunting leads only; no liveness or local telemetry coverage verified. Sigma validation and independent Codex review passed after path-case and ATT&CK-tag corrections.

### OPTIMJACK — Optimizely Web Experimentation supply chain compromise (Nov 16-17, 2026)

Attacker gained write access to customer "Project JavaScript" fields on Optimizely Web Experimentation, serving a crypto clipper / card skimmer / cookie-screenshot stealer / iOS exploit loader to visitors of 178 organizations (BBC, CNN, Zoom, Salesforce, GitLab, HSBC, IKEA, etc.) via Optimizely's own trusted CDN.

- `rules/optimjack/dns.yml` - DNS queries to C2/exfil domains
- `rules/optimjack/proxy.yml` - HTTP(S) requests to malicious hosts/paths
- `rules/optimjack/network.yml` - Outbound connections to C2 IPs
- `rules/optimjack/filehash.yml` - Known payload file hashes

**Sources:** [Report URI](https://blog.report-uri.com/worlds-largest-brands-infected-with-malware-via-optimizely/), [StepSecurity](https://www.stepsecurity.io/blog/optimjack-optimizely-hosted-scripts-crypto-clipper-card-skimmer), [Cynet](https://www.cynet.com/blog/optimjack-malicious-web-injection-across-cnn-zoom-salesforce-fox-and-more/)

**Caveat:** `cdn.optimizely.com` is the legitimate delivery path, not an IOC - do not blocklist it. `q1ls1ho9x7wsxlu.icu` and `ios-hack.icu` were registered minutes-to-hours after public IOC lists dropped and are Cloudflare-fronted; validate before hard-blocking.

### ConnectWise supply chain compromises (Oct 2026, two distinct incidents)

**A: SkyKick/Cloud Backup OAuth credential abuse** — a compromised M365 API secret belonging to ConnectWise Cloud Backup (SkyKick) was used to access customer M365 environments; Microsoft attributes it to Storm-0940 using the ARTEX AI agent framework. **B: ScreenConnect breach** — separate incident, ~50 orgs, ConnectWise's own Trust Center published reported C2 domains and operator names.

- `rules/connectwise-skykick-artex/network.yml` - confirmed + lower-confidence C2 IPs (split by confidence)
- `rules/connectwise-skykick-artex/application.yml` - scripted-tooling user agents + compromised app IDs
- `rules/connectwise-screenconnect-breach/dns_and_accounts.yml` - C2 domains + suspicious operator account names

**Sources:** [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise), [Huntress](https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access), [ConnectWise Trust Center](https://www.connectwise.com/company/trust/advisories)

**Caveat:** the unrelated "M365 Token-Replay, 97 accounts/79 orgs" story (Romanian AitM infra) is NOT part of this ConnectWise incident set — explicitly excluded after verification.

### LiteLLM / BerriAI supply chain compromise (two distinct incidents, Mar + Oct 2026)

March 2026: `litellm==1.82.7/1.82.8`, reportedly via a backdoored Trivy CI dependency (TeamPCP). October 2026: `litellm==1.107.0`, stolen GitHub CLI OAuth tokens via a leaked internal admin key, unattributed.

- `rules/litellm-teampcp-mar2026/{dns,network_connection,file_event}.yml`
- `rules/litellm-cookbackdoor-oct2026/{dns,proxy,file_event,process_creation}.yml`

**Sources:** LiteLLM/BerriAI advisory, Microsoft, Chainguard, OpenSourceMalware.

**Caveat:** March-incident file hashes are reported-but-unconfirmed (no primary source publishes them, secondary blogs conflict) — excluded from the rules rather than guessed at.

### Malicious "Claude Code" extension on Cursor / Fireworks AI breach (Oct-Nov 2026)

An access key Cursor issued to Fireworks AI was exposed in Fireworks' own breach; attackers pivoted into Cursor's internal systems and planted a trojanized "Claude Code" extension with a persistent SSH backdoor. Notion's exposure traces to the same Fireworks compromise via a separate path (Notion was a Fireworks customer).

- `rules/claude-code-cursor-ssh-backdoor/{network_connection,proxy,process_creation,file_event}.yml`

**Sources:** Cursor's own post-mortem, Microsoft, Expel, noma.security.

**Caveat:** claims the Fireworks breach also hit Uber appear only in aggregator pieces, not primary sources — marked unconfirmed.

### cPGuard / OpsShield autoupdate-channel hijack (Nov 1-2, 2026)

Attacker took over OpsShield's billing/licensing server via a fake trial account, stole the update-publishing key, pushed a malicious script in cPGuard 5.88.12-5.88.19 for ~70 minutes to ~2,950 customer servers as root.

- `rules/cpguard/{filehash,persistence,network,proxy}.yml`

**Sources:** OpsShield's own advisories, SecurityWeek, BleepingComputer, The Hacker News.

**Caveat:** exfil went to OpsShield's own hijacked licensing server, not attacker-registered C2 — the network.yml IP rule is heavily caveated (recon-only against OpsShield's portal, not confirmed customer-side C2).

### PHP2Shell — Check Point gateway + multi-vendor firewall campaigns (Nov 2026, two campaigns, one vuln class)

Campaign 1: Check Point gateways → TSGA/TSProxy backdoor → ESXi wiper (CVE-2026-109618/109619 + CVE-2026-123039 LPE). Campaign 2: Dream Security's "25 servers / US govt" report, same CVE pair chained with Fragnesia (CVE-2026-46300).

- `rules/php2shell/{network_connection,file_event,process_creation,webserver}.yml`

**Sources:** Check Point Research, The Hacker News, BleepingComputer, SecurityWeek.

**Caveat:** Campaign 1's IPs are single-source (Check Point only); Campaign 2 has no published IOCs at all (no rules written for it, documented in the vault note instead). Attribution to Armory Castle/UNC5221 is unconfirmed by the researchers themselves.

### DARKVIGIL / SlippyNunchucks — Sogou Input Method DNS hijack (Nov 2026)

China-aligned SlippyNunchucks hijacked DNS for Sogou Input Method's cleartext config-fetch to deliver the DarkVigil/FDMTP backdoor via a side-loaded DLL. CVE-2026-120422, patched in Sogou 16.10.

- `rules/darkvigil-sogou/{dns,network,filehash,proxy}.yml`

**Sources:** ESET Research/WeLiveSecurity (primary).

**Caveat:** `config.pinyin.sogou.com` is Sogou's own legitimate infrastructure, not an indicator.

### Qubole trusted-AWS-access supply chain attack (Oct-Nov 2026)

Attackers abused Qubole's trusted AWS access relationship to breach 12+ customer AWS environments via a compromised Qubole AWS account, malicious IAM principals, and TruffleHog-based credential validation.

- `rules/qubole-trusted-access/*.yml` (5 rules, AWS CloudTrail logsource)

**Sources:** Wiz CIRT (primary, with Sentra/Mandiant), CSO Online, The Register, SecurityWeek.

**Caveat:** a speculative `sso_agent.iso`/TCP 23458 indicator was explicitly NOT published — Wiz couldn't confirm it was ever deployed against a victim.

### AOMEI Backupper update-server compromise — UNC7017 (Apr-Jul 2026)

UNC7017 tampered with AOMEI Backupper's update server configs in three 5-10 min bursts to deliver CROSSROAD downloader → SHINYROAD backdoor, plus later ADAPTAGENT/Adaptix C2.

- `rules/aomei-backupper-unc7017/{network,dns,proxy,filehash,process_creation}.yml`

**Sources:** AOMEI's own statement, Google Cloud/GTIG (primary), ManageEngine METAL.

**Caveat:** network IOCs are confirmed (primary source + independent OTX cross-check); file hashes are reported-but-not-independently-verified except one cross-checked against Google's own YARA reference.

### GhostAction — GitHub Actions supply chain campaign (2025-2026)

Attackers planted malicious GitHub Actions workflows across compromised accounts/repos to exfiltrate secrets.

- `rules/ghostaction/{network,dns,proxy,process_creation,filehash,github_push_core,github_push_generic}.yml`

**Sources:** GitGuardian, StepSecurity, Socket, OpenSourceMalware, The Hacker News.

**Caveat:** the "Meta GitHub breach" story (SecurityWeek) is an unrelated, separate incident (stolen employee credential, no workflow-planting) — explicitly not conflated here. `github_push_generic.yml` is correlation-only (level: low) since its filenames are too common to alert on alone.

### npm supply chain, Oct 2026 — Shai-Hulud worm (SlugFest explicitly excluded)

Research disambiguated three storylines bucketed under one headline: a Ledger hardware implant (~$93M theft, no IOCs published, no rules written), "SlugFest" (an npm Trusted Publishing validation flaw, patched, never actively exploited, no rules written), and the real ongoing **Shai-Hulud npm worm** (3 waves: redhat-cloud-services, keyv/cacheable "ChainDrop," tensorlake) with genuine cross-corroborated IOCs.

- `rules/npm-shai-hulud-worm-2026/{dns,network,process_creation,filehash}.yml`

**Sources:** multiple independent sources per wave, see vault notes.

**Caveat:** Ledger implant and SlugFest intentionally have NO rules — nothing malicious/hunt-able exists for either; forcing rules would be fabrication.

### Rank Math PRO WordPress plugin supply chain compromise (Oct 2026)

Rank Math PRO v3.0.123 was compromised (CVE-2026-111862, CVSS 9.8), serving malicious packages via rankmath.com for ~11 hours, C2 to rank1cdn.com.

- `rules/rank-math-pro/{dns,file_event,wordpress_application}.yml`

**Sources:** Rank Math's own KB notice, Wordfence (both primary).

**Caveat:** no hashes/IPs were ever published for this campaign — network/file surfaces only. `wordpress_application.yml` uses non-standard field names that need mapping to your actual WP logging setup.

### Trigram — DPRK-linked infostealer/ClickFix campaign (Nov 2026)

Stormshield CTI uncovered an industrialized campaign impersonating ~50 blockchain/AI/logistics brands (Ritual, Mina, Metis, Mantle, Linea, Fuel, Webflow, DHL, DPD, Aramex) via fake recruitment, conference, and package-tracking sites. A ClickFix clipboard-hijack trick runs a dropper that deploys the OverLord infostealer. Correlated by Stormshield to Kimsuky/DPRK (UNK_DeadDrop cluster) via a shared admin email and a MongoDB username reused in the Oct 31 2026 `antd-img-crop` npm compromise.

- `rules/trigram/{dns,proxy,process_creation,process_creation_unix}.yml`

**Sources:** Stormshield CTI (primary), The Hacker News, securityonline.info, SafeDep.

**Caveat:** no file hashes published by any source reviewed — rules are domain/IP/process-based only. Stormshield's full IOC list runs to ~200 indicators; this note/ruleset captures the subset independently corroborated across 2+ sources, not the full list. Expect continued domain rotation.

### SCKit — ConnectWise ScreenConnect worm campaign (Nov 11-13, 2026)

Distinct from the Oct 2026 ConnectWise ScreenConnect breach above. A threat actor abused a blank-access-key flaw in the third-party RMM+ ScreenConnect extension to push rogue remote-access clients and a 16-file lateral-spread toolkit (SCKit, including a `RelayTrap` technician-session interceptor) across MSP-managed endpoints — 288 hosts/48 orgs in wave 1, 205 more hosts/41 orgs in wave 2 from new infrastructure.

- `rules/sckit-screenconnect-worm/{network_connection,dns,file_event,persistence,scheduled_task}.yml`

**Sources:** Microsoft Security Blog, Huntress (primary), The Hacker News, Beazley Security, ConnectWise Trust Center.

**Caveat:** no file hashes published in the sources reviewed — rules are IP/domain/artifact-name based. Initial access vector before the RMM+ abuse was still under investigation as of the last advisory reviewed.

### CVE-2026-90436 — Apache Axis RCE exploited against Confluence Data Center / N-able N-central (Nov 2026)

Critical unsafe-reflection RCE in end-of-life Apache Axis 1.x, bundled by both Confluence Data Center and N-able N-central. Rapid7 MDR confirmed exploitation against Confluence Data Center (Nov 13, 2026). A separate N-able N-central incident is correlated by Rapid7 to this CVE but NOT vendor-confirmed as the same flaw — kept in its own clearly-flagged ruleset.

- `rules/cve-2026-90436-axis-rce/network_connection_confluence.yml` - confirmed Confluence DC exploitation source IPs
- `rules/cve-2026-90436-axis-rce/network_connection_ncentral_legacy_api.yml` - N-central C2/miner IPs (correlated, unconfirmed)
- `rules/cve-2026-90436-axis-rce/webserver_ncentral_legacy_api.yml` - N-central SOAP fault request signature (correlated, unconfirmed)
- `rules/cve-2026-90436-axis-rce/file_event_ncentral_legacy_api.yml` - N-central host artifact hash (correlated, unconfirmed)

**Sources:** Rapid7 Emergent Threat Response (primary), Atlassian advisory, N-able's own Nov 13 update, rescana.com.

**Caveat:** the N-able N-central link to CVE-2026-90436 is Rapid7's inference, not confirmed by N-able itself — treat those four IOCs as correlated, not verified.

### BubbleLoader — trojanized software loader (WinRAR, x64dbg, Windows Media Player, Firefox Launcher, virtiofs) (Nov 2026)

A loader/packer that patches a legitimate signed binary's entry point and appends two PNGs (one a rolling XOR key, one hiding XOR-encrypted shellcode) to turn common tools into malware carriers. Uses runtime polymorphism (CPU-timestamp-seeded padding overwrites) so the unpacked payload's hash changes every execution — only the on-disk tampered-carrier hashes are stable IOCs.

- `rules/bubbleloader/file_event.yml` - hash match on 24 tampered carrier SHA-256s (primary, reliable)
- `rules/bubbleloader/process_creation.yml` - behavioral RWX-alloc/ntdll-hook rule (schema placeholder, needs EDR field mapping)

**Sources:** ReversingLabs (primary), kyberkit.com, Help Net Security.

**Caveat:** file-based IOCs only — no domains/IPs were published for this campaign.

### Microsoft agent-framework PyPI supply chain compromise (Nov 17, 2026)

Microsoft's official `agent-framework` PyPI package was compromised twice ~33 minutes apart (v1.26.1, v1.26.2), both stealing Azure/CI credentials via a `.pth`-triggered payload at Python startup. Suspected uploader is a same-day-created PyPI account (`vibiret`), not confirmed by PyPI or Microsoft.

- `rules/agent-framework-pypi-compromise/file_event.yml` - hash match on all 7 malicious wheel/.pth/.py artifacts

**Sources:** safedep.io, Aikido Security (primary, independently cross-checked), ox.security.

**Caveat:** the only network indicator is `webhook[.]site`, a legitimate shared service abused for exfil — documented as a hunting lead in the vault note, not forced into a Sigma rule.

### EggStreme v2 — Chinese APT malware rebuild targeting Philippine government (Nov 18, 2026)

Suspected Chinese APT group rebuilt its EggStreme fileless malware framework after Bitdefender's Sept 2025 exposure: new EggStremeFuel config encryption, a new loader cipher/payload format, an expanded EggStremeAgent command set, and a passive (non-beaconing) listening variant. Bitdefender assesses high confidence the operation continues targeting multiple Philippine government organizations, low-to-medium confidence on Taiwan.

- `rules/eggstreme-v2/dns.yml` - DNS queries to newer-protocol + original-infrastructure C2 domains
- `rules/eggstreme-v2/network_connection.yml` - outbound connections to C2/development IPs
- `rules/eggstreme-v2/file_event.yml` - known component/config file hashes (MD5)

**Sources:** Bitdefender (primary), The Hacker News, Infosecurity Magazine, alcybr — all derivative of the one Bitdefender IOC dataset, treat as single-source.

**Caveat:** indicators span Sept 2025-Nov 2026 compile times; older domains/IPs may be sinkholed or reassigned by now — re-verify liveness before blocking. No CVE/initial-access-vector confirmed for the 2026 wave.

### GL.iNet GoodCloud router/KVM backdoor campaign (Nov 20-23, 2026, updated)

Attackers exploited a vulnerability in GL.iNet's GoodCloud cloud remote-management platform to push custom malware to customer routers and KVM devices, including root-level reverse shells. GL.iNet patched the cloud flaw on Nov 20-21 but existing infections persist. A separately-reported, apparently older backdoor (first seen ~Sept 2025) on some GoodCloud-bound routers is not yet confirmed to be the same actor/campaign. **Nov 23 update:** added a look-alike dropper domain (`gl-inet.top`), two dropper-stage URLs, a wider C2 IP range, and KVM filesystem marker indicators, sourced from an independent forum IOC report and the RemoteToHome Consulting GitHub investigation.

- `rules/glinet-goodcloud-backdoor/network_connection.yml` - C2/reverse-shell IPs, including the `170.39.226.0/24` range
- `rules/glinet-goodcloud-backdoor/process_creation.yml` - masquerading process names (GL.iNet's own published IOC + older-backdoor process names)
- `rules/glinet-goodcloud-backdoor/file_event.yml` - dropped installer/payload filenames, modified startup script/netstat paths, KVM marker files, `/tmp/f` named pipe
- `rules/glinet-goodcloud-backdoor/dns.yml` - `gl-inet.top` look-alike domain
- `rules/glinet-goodcloud-backdoor/proxy.yml` - `ni.sh`/`n5` dropper-stage URLs over TCP 8000

**Sources:** [BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-exploit-glinet-cloud-flaw-to-infect-routers-kvm-devices/), [GL.iNet official advisory](https://www.gl-inet.com/blogs/blog/glinet-security-notice-2026-11-20), [PrivacyAffairs](https://www.privacyaffairs.com/glinet-router-backdoor/), [CIO Monitor](https://ciomonitor.com/articles/hackers-breached-gl-inet-s-cloud-to-plant-router-and-kvm-malware), [The Hacker News](https://thehackernews.com/2026/11/hackers-exploited-glinet-cloud-flaw-to.html), [RemoteToHome Consulting investigation](https://github.com/RemoteToHome-io/gl-security-incident-2026).

**Caveat:** no SHA-256 hashes were published for the November malware; detection here is filename/process/network based. The older backdoor's binary hash varies per device (41 unique hashes on 41 routers checked), so hash-matching would not work for it regardless. DNS query-name fragments reported for the older backdoor (`adguardns`, `lede-openproject`, etc.) are not confirmed full domains and were excluded from the rules. The older-backdoor findings come from a single primary source cluster (GL.iNet forum + RemoteToHome Consulting); treat with more caution than the independently-verified `ni.sh`/C2-IP findings. `api.trongrid.io` is legitimate TRON blockchain API infrastructure abused by the implant, not an indicator — do not block it.

### CVE-2026-131914 — Idunno.AntiCsrf ASP.NET unauthenticated RCE (Nov 2026)

Critical (CVSS 9.3) insecure-deserialization RCE in the defunct, unmaintained third-party ASP.NET WebForms module Idunno.AntiCsrf (last released 2008, no official patch). The module deserializes the CSRF token before validating it, so a single unauthenticated POST to any anonymously-reachable `.aspx` endpoint can achieve RCE in the IIS worker process. Disclosed by Google Mandiant, which reports active exploitation in the wild but published no attacker C2 infrastructure.

- `rules/idunno-anticsrf-cve-2026-131914/webserver.yml` - anomalous POST to `.aspx` carrying `__CSRFCOOKIE`/`__CSRFTOKEN` with HTTP 302/500 response
- `rules/idunno-anticsrf-cve-2026-131914/file_event.yml` - vulnerable DLL inventory match via 3 verified SHA-256 hashes (exposure detection, not malware detection)
- `rules/idunno-anticsrf-cve-2026-131914/process_creation.yml` - `w3wp.exe` spawning a shell/script child (generic post-exploitation signal, low/medium confidence)

**Sources:** [Mandiant advisory MNDT-2026-0048](https://github.com/mandiant/Vulnerability-Disclosures/blob/master/2026/MNDT-2026-0048.md) (primary), [The Hacker News](https://thehackernews.com/2026/11/hackers-exploit-critical-aspnet-anti.html), [zerohunt.ai technical writeup](https://zerohunt.ai/blog/cve-2026-131914-idunno-anticsrf-aspnet-rce/).

**Caveat:** Mandiant published no attacker domains/IPs — these rules detect the exploitation technique and the vulnerable artifact itself, not attacker network infrastructure. No vendor patch exists; remediation is to remove the module entirely.

### Webworm / NtMonitor VPN — modified SoftEther VPN Bridge campaign (Nov 2026)

Rapid7 (moderate confidence) attributes a stealth-rebuilt SoftEther VPN Bridge binary, rebranded "NtMonitor VPN," to the China-aligned espionage group Webworm. No new malicious functionality was added — the rebuild exists purely to strip SoftEther's detection fingerprint (renamed endpoints, swapped watermark format, encrypted config, embedded resource archive) while posing as legitimate network-monitoring software. Only one public sample is known.

- `rules/webworm-ntmonitor-softether-2026/process_creation.yml` - PE metadata match (`netcapa.exe` original filename, "Network Systems Solutions Inc." product/company strings)
- `rules/webworm-ntmonitor-softether-2026/service_creation.yml` - `SEVPNBRIDGE` service install (correlation-only, low confidence)
- `rules/webworm-ntmonitor-softether-2026/file_hash_and_config.yml` - known sample SHA-256 hashes + `setting.conf` encrypted-config filename
- `rules/webworm-ntmonitor-softether-2026/proxy_http_paths.yml` - renamed tunnel endpoints `/update/alive.cgi`, `/update/picture.cgi`
- `rules/webworm-ntmonitor-softether-2026/network_connection_c2.yml` - reported C2 IP (secondary-sourced)

**Sources:** [Rapid7](https://www.rapid7.com/blog/post/tr-spying-on-governments-no-malware-custom-webworms-toolkit-softether-bridge) (primary), [The Hacker News](https://thehackernews.com/2026/11/webworm-suspected-of-modifying.html).

**Caveat:** single known sample, moderate-confidence attribution. The C2 IP and two config-file hashes came from secondary outlets quoting Rapid7's IOC list (direct extraction from Rapid7's own blog was not possible this run) — treat those specific values with more caution than the directly-sourced sample hash and filename/metadata indicators. No attacker-registered domain was published.

### Cisco Expressway CVE-2026-76466 exploitation (Nov 2026)

Unauthenticated root RCE in the clustered database service of Cisco Expressway-C/E (hard-coded Erlang distribution cookie, no client-cert validation). Cisco fixed it Oct 21, 2026; a public PoC landed on GitHub, and F6 (published Nov 19) reported the first observed in-the-wild exploitation, against a Russian organization — 2 internet-facing devices breached, pivoted to 2 more internal cluster nodes, then staged Python recon/credential-theft tooling (SMB/SQL Server/WinRM/GitLab).

- `rules/cisco-expressway-cve-2026-76466/network_connection.yml` - F6's two attacker source IPs
- `rules/cisco-expressway-cve-2026-76466/file_event.yml` - staged Python script path pattern under `/mnt/harddisk/`
- `rules/cisco-expressway-cve-2026-76466/application.yml` - Erlang `nodeup 'wombat@127.0.0.1'` exploitation log signature

**Sources:** [F6](https://f6.security/media-center/press-releases/cisco-vulnerability-exploitation/) (primary), [TheHackerNews](https://thehackernews.com/2026/11/hackers-exploit-critical-cisco.html), [SecurityWeek](https://www.securityweek.com/hackers-exploit-cisco-expressway-vulnerability-soon-after-poc-release/), [SecurityAffairs](https://securityaffairs.com/203598/hacking/hackers-exploit-cisco-expressway-flaw-cve-2026-76466-to-breach-russian-organization.html).

**Caveat:** all technical IOCs trace to F6's single report (widely syndicated, not independently corroborated). Only one confirmed victim; treat the two IPs as tied to this specific incident, not a comprehensive list for the whole exploitation wave. No file hashes published for the staged scripts.

### Volant Manticore — Iran-aligned KuboShell IPFS backdoor espionage campaign (Nov 2026)

Check Point Research disclosed a previously undocumented MOIS-linked group targeting Cyprus (telecom, airlines, critical infrastructure) and, from Sept 2026, Saudi Arabia (healthcare), via phishing lures delivering an IPFS-based backdoor (KuboShell) and a MuddyC2Go-derived post-compromise framework (Homa).

- `rules/volant-manticore/network_connection.yml` - hardcoded Homa stager C2 IP:port
- `rules/volant-manticore/proxy.yml` - medochomie domain + N-able RMM installer path
- `rules/volant-manticore/file_event.yml` - lure filenames and KuboShell artifact paths

**Sources:** [Check Point Research](https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/) (primary), [The Hacker News](https://thehackernews.com/2026/11/iran-aligned-volant-manticore-uses-ipfs.html), [Brandefense](https://brandefense.io/security-news/volant-manticore-campaign-cyprus-saudi).

**Caveat:** single primary source for all technical IOCs; narrative corroboration only from secondary outlets. Attribution to MOIS/Iran is Check Point's own assessment. IPFS/Pinata are abused legitimate services, not attacker infrastructure — do not blocklist them.

### GT13 — Check Point Security Management Server intrusion campaign (Oct-Nov 2026)

GreyNoise (sensor-based, AI-assisted-campaign assessment) tracked an unattributed actor exploiting Rejetto HFS (CVE-2026-61500) and Check Point SmartConsole (CVE-2026-16232) to compromise 24 Check Point Security Management Servers across 22 organizations in 17 countries, using one victim as an operational relay.

- `rules/gt13-checkpoint-smcompromise/dns.yml` - newpayapp.com and known subdomains
- `rules/gt13-checkpoint-smcompromise/file_event.yml` - ld.so.preload persistence + implant .so path
- `rules/gt13-checkpoint-smcompromise/network_connection.yml` - two ExpressVPN-egress IPs used during the Oct 2 HFS exploitation window (flagged low-confidence standalone, shared VPN infra)
- `rules/gt13-checkpoint-smcompromise/webserver.yml` - HFS `loginSrp1` endpoint probing pattern consistent with the CVE-2026-61500 PRNG-recovery exploit technique

**Sources:** [GreyNoise](https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign) (primary), [SecurityWeek](https://www.securityweek.com/check-point-security-management-servers-hacked-in-ai-assisted-campaign/).

**Caveat:** single primary source. ~70 IPs observed in the campaign are ExpressVPN egress nodes (shared VPN infrastructure, not attacker-owned) and were deliberately excluded as indicators; the 2 IPs in `network_connection.yml` are included only as a dated, explicitly-caveated weak signal. No file hashes were published for the "ZULT" implant (download failed in GreyNoise's observation window).

### Inception / O-UNC-053 — SSO vishing campaign (active since Oct 2026, reported Nov 23-25, 2026)

A ShinyHunters-linked threat cluster (Okta's O-UNC-053) rebranded onto a new "Inception" extortion leak site and runs a large-scale voice-phishing (vishing) operation: operators call employees posing as IT support, walk them to a legal-themed lookalike domain mimicking the org's Okta/NetIQ sign-in page, and harvest SSO credentials plus MFA codes/pushes.

- `rules/inception-sso-vishing/dns.yml` - DNS queries to 21 confirmed phishing-kit domains
- `rules/inception-sso-vishing/proxy.yml` - HTTP(S) requests to the same 21 domains

**Sources:** [ReversingLabs](https://www.reversinglabs.com/blog/threat-researchers-notebook-sso-vishing-campaign-associated-with-emerging-inception-extortion-group) (primary), [BleepingComputer](https://www.bleepingcomputer.com/news/security/new-inception-extortion-gang-launches-large-scale-vishing-campaign), [Infosecurity Magazine](https://www.infosecurity-magazine.com/news/inception-extortion-sso-vishing).

**Caveat:** ReversingLabs attributes 41 more domains at high confidence and 4 at medium confidence via infra pivots, and Okta's own report cites "more than 70" domains overall, but neither has published those full lists — only the 21 confirmed here are in the rules. Leak-site victim claims (AMD, Cigna, Henry Schein, Paychex, PepsiCo, AutoZone, Lucid Motors) are unverified extortion claims, not confirmed breaches. Victims' own legitimate Okta tenants (e.g. amd.okta[.]com) are abused as camouflage redirects, not attacker infrastructure — do not blocklist them.

### wfx-loot — GitHub Actions / npm CI secret stealer (active since Nov 10, 2026)

Self-erasing CI secret-stealing campaign using ~4,800 hijacked GitHub accounts to inject a shell-script stealer into GitHub Actions workflows and npm `postinstall` hooks across tens of thousands of repositories, then revert the commit and delete the workflow run/logs. Steals cloud, package-registry, Kubernetes/Vault and AI provider credentials; plants AWS/Azure/GCP cloud persistence that survives secret rotation. Mid-campaign shifted exfiltration from direct HTTP C2 to Telegram bots. Status as of the last public update (24 Nov) is unconfirmed.

- `rules/wfx-loot/network_connection.yml` - 3 known HTTP exfiltration IPs
- `rules/wfx-loot/proxy.yml` - exfil path + Telegram Bot API callback to the known chat ID (hostname-anchored)
- `rules/wfx-loot/file_event.yml` - known payload SHA-256 + injected filename pattern
- `rules/wfx-loot/webserver.yml` - GitHub probe-PR title/branch and commit-message pattern

**Sources:** [OX Security](https://www.ox.security/blog/thousands-of-github-accounts-hijacked-with-wfx-loot-ci-secret-stealing-malware-via-github-actions-npm/) (primary, 12 Nov), [StepSecurity consolidated update](https://www.stepsecurity.io/blog/wfx-loot-campaign-update-30-november-2026) (30 Nov), [GitGuardian](https://blog.gitguardian.com/wfx-loot-a-ci-secret-stealer-pushed-with-stolen-github-credentials/), [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-wfx-github-ci-secret-stealer-20261112-csa/).

**Caveat:** scale figures (accounts, probe PRs, confirmed exfiltrations) disagree across sources and are reported as ranges, not exact counts. IPs and Telegram bot IDs may rotate; campaign end date is unconfirmed. Possible link to the October "GhostAction" campaign is unresolved (one actor vs. two).

### React2Keys — React2Shell (CVE-2025-55182) credential harvesting campaign (Nov 9-19, 2026)

AI-automated campaign exploiting an unauthenticated RCE in Next.js Server Actions to harvest 50,000+ credentials (cloud, AI provider, database, payment, crypto) from 19,000+ hosts at 400+ organizations. CloudSEK accessed the attacker's own infrastructure to map the full attack lifecycle. Plants a confirmed SSH persistence key in victim `authorized_keys` files that survives patching.

- `rules/react2keys/file_event.yml` - exact attacker SSH public key planted for persistence (CloudSEK's own confirmed IOC)
- `rules/react2keys/webserver.yml` - behavioral React2Shell exploitation request pattern (no fixed attacker IP/domain published)

**Sources:** [CloudSEK](https://www.cloudsek.com/blog/react2keys-react2shell-ai-powered-credential-theft) (primary), [BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-powered-react2keys-campaign-steals-secrets-from-400-organizations), [Dark Reading](https://www.darkreading.com/application-security/react2keys-campaign-credentials-react2shell).

**Caveat:** single-source technical report (CloudSEK); other outlets cite CloudSEK as sole source. No attacker-controlled network IOCs (C2 domain/IP) were published — the SSH key is the only fixed, high-confidence indicator. CloudSEK itself found 8 of 9 "live" Telegram bot tokens discovered during investigation belonged to victims, not the attacker — do not treat unlisted Telegram tokens as attacker infrastructure.

### Trojanized Microsoft Store apps — 2FA Code Engine / Ascalora / Velora Auth / Vespera Auth backdoors (Sep-Nov 2026)

Palo Alto Networks Unit 42 found four trojanized apps distributed through the Microsoft Store: a Win32/WinGet "2FA Code Engine" loader (wave 1), then MSIX/Electron "Ascalora" (AI image upscaler), "Velora Auth" and "Vespera Auth" (fake 2FA authenticators, wave 2, mostly Microsoft-signed). Apps abuse the `runFullTrust` UWP capability to escape the AppContainer sandbox, hiding malicious JS in a ~182MB Electron `app.asar` wrapper. Uses a Telegram-channel dead-drop (XOR marker `h4y5`) to resolve live C2 gateway domains, AV-aware delivery gating (aborts if non-Defender AV present), AES-256-GCM C2 comms, and multi-stage payloads disguised as "Boost Note.exe"/"GitHubDesktop.exe"/"Fileside.exe".

- `rules/msstore-backdoors/dns.yml` - 13 C2/distribution/staging domains (exact + subdomain)
- `rules/msstore-backdoors/proxy.yml` - `/ghx/`, `/g.php`, `/boost.zip` paths, stager filenames, `X-Instance-Id` header pattern
- `rules/msstore-backdoors/file_event.yml` - 13 verified SHA-256 hashes (installers, Electron entrypoints, PowerShell stagers, archives)
- `rules/msstore-backdoors/process_creation.yml` - Defender exclusion abuse + disguised Stage-2/3 process names

**Sources:** [Unit 42 IOC report](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-11-29-Trojanized-applications-in-app-store.txt) (primary), [BleepingComputer](https://www.bleepingcomputer.com/news/security/fake-2fa-and-ai-apps-on-microsoft-store-hide-backdoors/).

**Caveat:** `t.me` Telegram preview infrastructure (149.154.167.99) is the dead-drop lookup mechanism, not attacker-owned C2 — excluded as an indicator. All 4 apps were removed from the Microsoft Store after Unit 42's disclosure; treat domains as possibly already sinkholed/abandoned, verify liveness before blocking.

### GreedyRat — Android TV box bandwidth-monetization botnet (disclosed Nov 30, 2026)

Botnet hijacking cheap white-label Android TV boxes/projectors (some reportedly sold pre-infected) to silently run 6-8 legitimate bandwidth-sharing SDKs per device, plus ad-click fraud, proxy resale and cloud-phone rental. XLab (QiAnXin) estimates 100,000+ daily active nodes and ~4 years of prior activity. One core C2 domain was sinkholed 9 Nov 2026, but the attacker retains an Android-box firmware update channel as a reinfection vector.

- `rules/greedyrat/dns.yml` - 6 C2/infrastructure domains (exact + subdomain)
- `rules/greedyrat/network_connection.yml` - MQTT C2 broker IP:port
- `rules/greedyrat/file_event.yml` - 3 known downloader MD5 hashes

**Sources:** [XLab/QiAnXin](https://blog.xlab.qianxin.com/greedyrat-turns-android-tv-boxes-into-a-money-printing-cloud-phone-farm-proxyjacking-empire) (primary), [The Hacker News](https://thehackernews.com/2026/11/greedyrat-botnet-turns-hijacked-android.html), [Threadlinqs TL-2026-7093](https://intel.threadlinqs.com/threat/TL-2026-7093).

**Caveat:** single-origin technical report (XLab); other outlets cite XLab as sole source. `aibigdatausa.com` is sinkholed as of 9 Nov 2026 - a DNS hit there confirms an infected device, not live attacker C2 communication. Device MAC OUI prefixes are an explicitly weak signal per the source itself; do not treat an OUI match as confirmed compromise.

### NemesIIS — Microsoft IIS/ASP.NET mass exploitation, CVE-2026-142748 (Dec 2026)

Microsoft patched a critical (CVSS 9.8) unauthenticated code-injection RCE in
classic ASP.NET on .NET Framework (IIS, SharePoint/Exchange front-ends using
legacy ASP.NET) on Dec 8 2026 Patch Tuesday. Mass exploitation started within
hours; Huntress counted 2,261 compromised hosts across ~1,437 orgs by Dec 10.
Multiple opportunistic actors are riding the same RCE for cryptomining
(XMRig via a Rust/TDGate dropper), RAT deployment (TDGate, NukeRAT, GodPotato
privilege escalation, Cobalt Strike per Rapid7/Talos), and now web shell
deployment that persists past patching (Field Effect, Dec 10).

- `rules/nemesiis-iis-rce/network_connection.yml` - cross-confirmed C2/mining-pool infrastructure (critical)
- `rules/nemesiis-iis-rce/network_connection_delivery.yml` - payload-delivery/dropper hosts, lower confidence/fast-churning (medium)
- `rules/nemesiis-iis-rce/network_connection_artex_panel.yml` - confirmed ARTEX agentic-offensive-framework panel + FleetAgent V8 RAT C2 (eSentire TRU, Dec 12 update; critical)
- `rules/nemesiis-iis-rce/file_event.yml` - 19 known payload SHA-256 hashes
- `rules/nemesiis-iis-rce/file_event_fleetagent.yml` - FleetAgent V8 RAT + stage-1 PowerShell stager hashes (eSentire TRU, Dec 12 update; critical)
- `rules/nemesiis-iis-rce/webserver.yml` - exploit request pattern + web shell naming convention in IIS logs

**Sources:** [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet), [Field Effect](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748), [Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/), [Bitdefender IOC CSV](https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis-iocs.csv), [eSentire TRU](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity).

**Caveat:** this is mass, multi-actor opportunistic exploitation, not one
campaign/one actor - the delivery-host IP population churns fast (days, not
weeks); re-verify before long-term blocking. The `zoom.exe` sample carries a
legitimate Zoom code signature per Field Effect - the SHA-256 hash is the
indicator, not the signer.

### OpenCode ClickFix Crypto Stealer (Dec 2026)

Microsoft Threat Intelligence (published Dec 8, widely reported Dec 9)
disclosed a ClickFix campaign targeting cryptocurrency users that abuses the
legitimate open-source OpenCode AI coding agent as a remotely-tasked
execution engine. A fake-CAPTCHA lure on a crypto-price site tricks victims
into pasting a PowerShell command into the Windows Run dialog, which
installs a malicious "PDF Viewer" browser extension and a task runner that
launches OpenCode (free-tier models) with attacker-supplied prompts
disguised as an "emergency backup" to steal cookies and system info. This is
unrelated to the previously-covered `pharmacare-clickfix-cncmachinerms`
ClickFix campaign - different lure, C2, and payload.

- `rules/opencode-clickfix-stealer/dns.yml` - C2/fallback domains (wln.ink + lookalikes, exact + subdomain)
- `rules/opencode-clickfix-stealer/proxy_requests.yml` - tasking/exfil HTTP+WebSocket endpoints, host+path gated
- `rules/opencode-clickfix-stealer/file_event.yml` - 5 known SHA-256 hashes
- `rules/opencode-clickfix-stealer/process_creation.yml` - attacker task-runner artifacts (install path, env var, prompt files) - not OpenCode itself

**Sources:** [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) (primary), [BleepingComputer](https://www.bleepingcomputer.com/news/security/clickfix-attacks-install-opencode-ai-agent-to-steal-victims-data/), [Gurucul](https://community.gurucul.com/articles/ThreatResearch/ClickFix-campaign-targets-crypto-users-9-12-2026).

**Caveat:** no threat actor name, first-seen date, or victim count was
published. Domain/hash corroboration from Gurucul and cybersecuritynews.com
both cite Microsoft's original research - treat as corroborated
republication, not independent discovery. OpenCode is legitimate software
being abused; its mere presence on a host is not an indicator by itself.

### Fortinet FortiManager/FortiAnalyzer Auth Bypass, CVE-2026-147577 (Dec 2026)

Fortinet advisory FG-IR-26-290 (published Dec 9 2026, CVSS 9.6, CWE-287
authentication bypass in the web admin GUI of FortiManager/FortiAnalyzer
incl. Cloud variants) confirms in-the-wild exploitation on FortiManager via
crafted HTTP/HTTPS requests, no login required. Affects 8.0.1-8.0.2 and
7.6.8; fixed in 8.0.3/7.6.9. Added to CISA KEV Dec 10 2026, remediation due
Dec 13. Fortinet published 4 confirmed attacker IPs and a dropped-file
indicator directly in the advisory.

- `rules/fortimanager-cve-2026-147577/network_connection.yml` - 4 confirmed attacker source IPs (critical)
- `rules/fortimanager-cve-2026-147577/file_event.yml` - dropped file `/tmp/a_auth_keys.bak` (high)

**Sources:** [Fortinet FG-IR-26-290](https://fortiguard.fortinet.com/psirt/FG-IR-26-290) (primary), SecurityWeek, SecurityAffairs.

**Caveat:** IOCs are single-source (Fortinet's own advisory) though the
advisory itself is authoritative/primary. No victim org named. Distinct
from the separate, not-yet-exploited FG-IR-26-295 (CVE-2026-149137) on the
same products.

### TURNTAG ICS Malware / STRUVITE Threat Group - Rockwell PLC Campaign (Dec 2026)

Dragos published an intel brief (Dec 9 2026) naming TURNTAG the 10th known
ICS-specific malware family and STRUVITE the threat group behind it,
covering a two-wave campaign from late July 2026: wave 1 locked operators
out of ~1,800-2,000 MicroLogix controllers at 100+ US water utilities across
12+ states (boil-water advisories, at least one plant offline); wave 2 (Jul
28-31) used TURNTAG against 300+ CompactLogix controllers at water,
wastewater, oil/gas, and manufacturing sites to silently alter stored tag
values (97% of targeted controllers had at least one altered value).
TURNTAG fails against CompactLogix with CIP Security enabled.

- `rules/turntag-struvite/file_event.yml` - attacker-tooling SHA-256 hashes (identification/attribution only, not expected on victim networks - medium)
- `rules/turntag-struvite/network_connection.yml` - behavioral CIP write-service detection (0x4D/0x53/0x4E on TCP 44818), requires a site-specific HMI/engineering-workstation allowlist before use (medium as-shipped)

**Sources:** [Dragos intel brief](https://hub.dragos.com/hubfs/Reports/dragos-intel-brief-turntag-2026.pdf) / [Dragos blog](https://dragos.com/blog/turntag-ics-malware-struvite) (primary), SecurityWeek, The Hacker News, WIRED.

**Caveat:** the hash rule has low direct victim-network detection value by
design (attacker-host artifacts, not victim-side malware) - its purpose is
threat-intel correlation. The behavioral CIP rule ships with its allowlist
filter commented out as a template; it alerts on ALL qualifying CIP writes
until a site populates and enables a real HMI/engineering-workstation
allowlist, and field names vary by ICS monitoring product (map before
deploying).

### NemesIIS - CVE-2026-142748 Mass IIS/ASP.NET Exploitation (Dec 2026)

Critical unauthenticated RCE in classic ASP.NET on .NET Framework (IIS,
Windows Server 2012-2025; ASP.NET Core/.NET 5+ not affected). Public exploit
code and in-the-wild exploitation confirmed Dec 8-9 2026; mass exploitation
across 2,200+ hosts reported within days. Post-exploitation includes
ASP.NET machine-key theft, web shells, Cobalt Strike, and crypto miners.

- `rules/nemesiis-cve-2026-142748/network_connection_c2.yml` - confirmed Cobalt Strike beacon C2 IP (critical)
- `rules/nemesiis-cve-2026-142748/network_connection_threat_actor.yml` - Rapid7 confirmed threat-actor source IPs (high)
- `rules/nemesiis-cve-2026-142748/network_connection_recon.yml` - single-edge scan-source IPs, high churn (medium)
- `rules/nemesiis-cve-2026-142748/process_creation.yml` - w3wp.exe -> vbc.exe/cmd.exe exploit-compile chain, execution canary, machine-key registry theft
- `rules/nemesiis-cve-2026-142748/webserver_requests.yml` - IIS request-path patterns (3-dot traversal, encoded Unicode quote chars, WinSxS references)

**Sources:** Beazley Security (BSL-A1259), cyber-defence.io SIEM analysis, Rapid7 ETR.

**Caveat:** recon/scan-source IPs are single-edge observations and churn fast - use for hunting context, not blocking.

### PLUME CASTLE / FLASHHILL - SharePoint Zero-Day + NetScaler Firmware-Resistant Bootkit (Dec 2026)

China-nexus espionage cluster (formerly UNC6851, Microsoft: Storm-2562)
reported by GTIG/Mandiant Dec 10 2026. Exploited SharePoint CVE-2026-56164
as a zero-day from May 2026, then pivoted into NetScaler/StoreFront to
deploy FLASHHILL, a FreeBSD bootloader implant that survives reboots,
config resets, and firmware upgrades, plus the in-memory-only COLDSTART
Windows framework.

- `rules/plume-castle-flashhill/file_event.yml` - FLASHHILL/SMOKEHILL/WINDHILL bootkit and webshell file paths
- `rules/plume-castle-flashhill/proxy_sharepoint_exploit.yml` - SharePoint CVE-2026-56164 exploit request pattern
- `rules/plume-castle-flashhill/network_connection_obfnet.yml` - suspected obfuscation-network source IPs
- `rules/plume-castle-flashhill/process_access_coldstart_lsass.yml` - w3wp.exe/wsmprovhost.exe LSASS access (only log-visible side effect of memory-only COLDSTART)

**Sources:** Google Cloud/GTIG blog (primary), The Hacker News, Security Affairs.

**Caveat:** Google gated its full GTI IOC collection behind VirusTotal registered-user access; only openly-published indicators are covered here. COLDSTART itself has no static file/network signature (memory-only).

### Contracon / Krybit - Exposed FortiGate Ransomware Staging Server (Dec 2026)

SOCRadar found an unauthenticated ransomware staging server exposing stolen
sessions/configs for 238 compromised FortiGate firewalls (27 countries),
plus a previously-undocumented ransomware brand "Contracon" (modified
The Gentlemen encryptor) and Krybit data-theft tooling. Persistence used a
planted `forticloud-sync` admin account auto-restored daily via FortiOS
Automation Stitches - a reused 2025 Fortinet auth-bypass TTP pattern
(CVE-2024-55591/CVE-2025-24472), not a new vulnerability.

- `rules/contracon-fortigate/fortios_admin_backdoor.yml` - planted `forticloud-sync` admin account / `Automatically Syncing` automation stitch
- `rules/contracon-fortigate/file_event_ransomware.yml` - `.t3zkep` encrypted-file extension, `README-CONTRACON.txt` ransom note
- `rules/contracon-fortigate/file_event_hashes.yml` - Contracon encryptor hashes
- `rules/contracon-fortigate/network_connection.yml` - associated infrastructure

**Sources:** BleepingComputer, SOCRadar.

**Caveat:** initial access vector to the 238 firewalls is unconfirmed; the admin-account/automation-rule names are operator-chosen strings and could be renamed by a different actor.

## License

Apache 2.0

### NemesIIS Autohunt - Self-Spreading IIS/ASP.NET Worm (Dec 2026)

ESET-disclosed self-propagating worm exploiting CVE-2026-142748 (NemesIIS)
to scan, exploit, and auto-infect internet-facing IIS/ASP.NET servers,
pulling a payload (`iis.exe`) from 3 attacker domains. Distinct sub-campaign
from the broader NemesIIS mass-exploitation wave already covered elsewhere
in this repo (ransomware/miner payloads) - single-primary-sourced to ESET
as of publish.

- `rules/nemesiis-autohunt-worm/dns_queries.yml` - worm payload-host domains
- `rules/nemesiis-autohunt-worm/proxy_requests.yml` - `/sys/iis.exe` download + C2 report path
- `rules/nemesiis-autohunt-worm/file_event.yml` - `iis.exe`/`sihosts.exe` hashes

**Sources:** ESET Research (X/Infosec.Exchange), SecurityAffairs.

**Caveat:** single-primary-sourced to ESET; no independent vendor has separately confirmed this worm's specific infrastructure.

### MIOU - Fake Crypto Tools and MCP Server Supply Chain Campaign (Dec 2026)

Ongoing GitHub-hosted malware campaign (Apiiro, StepSecurity) distributing
loaders via fake crypto utilities and MCP server repos across a fork farm;
older than first reported (earliest activity Feb 2026). Funds 23+ tracked
clipper wallets (~$114,500 observed, partly cashed out within days of
disclosure).

- `rules/miou-fake-crypto-tools/dns_queries.yml`, `proxy_requests.yml`, `network_connection.yml` - C2/exfil domains and IPs
- `rules/miou-fake-crypto-tools/process_creation.yml` - loader execution pattern
- `rules/miou-fake-crypto-tools/file_event.yml` - 17 SHA-256 loader hashes
- `rules/miou-fake-crypto-tools/registry_event.yml` - persistence artifact

**Sources:** OpenSourceMalware.com (Pass 3 update), Apiiro, StepSecurity.

**Caveat:** wallet addresses and malicious repo/account names are real indicators but not directly SIEM-huntable; documented in INDEX.md as reference-only.

### UAC-0244 SilentLoop - "Ukrainian Queens" Campaign (Dec 2026)

CERT-UA-tracked cluster (merged UAC-0247/UAC-0244) running a fake dating/
modelling site lure dropping SilentLoop (PowerShell RAT, C2 via Telegram),
a Python SOCKS5 reverse proxy implant, and CamelSpy (Android info stealer).

- `rules/uac-0244-ukrainian-queens/dns_queries.yml` - lure + C2 domains
- `rules/uac-0244-ukrainian-queens/network_connection.yml` - SOCKS5 C2 IP
- `rules/uac-0244-ukrainian-queens/file_event.yml` - 7 confirmed-malicious sample hashes
- `rules/uac-0244-ukrainian-queens/process_creation.yml` - scheduled-task/PowerShell execution chain

**Sources:** Synaptic Systems, CERT-UA, Malpedia, Mallory.ai.

**Caveat:** per-build AES keys/certs are not durable IOCs (fresh per sample).

### DEUTZ SerDia - Software Update Supply Chain Compromise (Dec 2026)

Attackers hijacked the update channel for DEUTZ AG's SerDia engine
diagnostic tool, delivering password-stealing malware (ZZStealer) to
1,000+ Windows devices across hundreds of enterprises.

- `rules/deutz-serdia-supply-chain/dns.yml`, `proxy.yml` - C2 domain + collector paths
- `rules/deutz-serdia-supply-chain/file_event.yml` - staging dir/persistence paths + 21 hashes
- `rules/deutz-serdia-supply-chain/process_creation.yml` - PowerShell/rundll32 DPAPI DLL loading

**Sources:** Microsoft Threat Intelligence, Field Effect, Blackpoint Cyber, Security Affairs.

**Caveat:** shared hosting IP `85.209.49.57` excluded as an indicator - it also serves DEUTZ's legitimate update channel.

### Hostile Harbor - AitM Microsoft 365 Phishing Kit (Dec 2026)

Huntress-tracked adversary-in-the-middle (AitM) phishing kit relaying genuine
M365/Entra ID sign-ins (including MFA) and, ~18 seconds after a successful
sign-in, scripting registration of a persistent attacker-controlled TOTP
authenticator named "NO_DEVICE" that survives password reset. 2,890+
successful logins across 286 identities in 265 partner orgs. Moderate-high
confidence variant of RedLogin (Push Security).

- `rules/hostile-harbor-aitm-phishing/dns_proxy_domains.yml` - active vs. historical landing/C2 domains, proxy URL-path rule for a retired lure path
- `rules/hostile-harbor-aitm-phishing/network_connection_ips.yml` - takeover host (historical IPv4 + active IPv6) and password-relay IPs
- `rules/hostile-harbor-aitm-phishing/entra_id_signin.yml` - NO_DEVICE authenticator registration (critical, highest-fidelity signal) + AADSTS7000229/50058 lure-app silent sign-in pattern (medium)

**Sources:** [Huntress](https://www.huntress.com/blog/hostile-harbor-phishing-kit) (primary), BleepingComputer, badgersignal.com, Threadlinqs (TL-2026-8272/8369).

**Caveat:** residential-proxy password-relay IPs are explicitly described by Huntress as near-useless to block (constant rotation) and are excluded; two domains (a compromised third-party redirector and one single-source historical domain) are flagged lower-confidence in the rule falsepositives. Codex fixed a bare-host `contains` match missing a boundary anchor and a logsource/service mismatch on the Entra ID rule.

### LILITH_VITE_V3 - Vite Dev Server CVE-2026-140097 Exploitation (Dec 2026)

A third, distinct implant family (alongside the already-covered `_sw_rpc` and
Havoc implants) exploiting the same Vite dev-server virtual-module injection
CVE. Lupovis's sensors caught LILITH_VITE_V3 in the wild from Nov 15 2026 -
15 days before the CVE was publicly disclosed (Nov 10 advisory, Unit42
observed exploitation from Dec 2). It is a header-triggered, in-memory
Node HTTP-hook RCE with anti-rival/anti-scan logic; unlike its sibling
implants it has no SSH-key-drop, no Docker escalation, and no recovered
payload hash.

- `rules/lilith-vite-cve-2026-140097/webserver_requests.yml` - generic CVE-2026-140097 exploitation pattern + LILITH_VITE_V3-specific trigger header/markers
- `rules/lilith-vite-cve-2026-140097/network_connection_sources.yml` - 27 Lupovis-observed exploit-source IPs (single-source, rented infra - expect churn)
- `rules/lilith-vite-cve-2026-140097/file_event.yml` - `/tmp/.ls1a` second-stage drop

**Sources:** [Lupovis](https://www.lupovis.io/blog/vite-sw-rpc-backdoor-claude-codex-antigravity) (primary, single-source for all LILITH_VITE_V3-specific indicators), HelpNetSecurity, SecurityWeek, CISA KEV (added Dec 11 2026, due Dec 14).

**Caveat:** CVE is patched (6.4.6/7.3.8/8.1.7/8.2.5/8.3.7) but patching does not remediate already-exploited hosts since the implant hides from scans. All LILITH_VITE_V3-specific indicators are single-sourced to Lupovis; other outlets cite Lupovis without independent telemetry. Codex fixed an unescaped `?` wildcard in a marker string.

### Bex (bex-co/bex) GitHub Actions CI Secrets Exfiltration (Dec 2026)

Attacker compromised bex-co/bex (open source deployment platform, ~2,000
stars) via its maintainer account and later its GitHub App bot identity,
pushing malicious commits to `main`. Three generations: network exfil of
env+kubeconfig to a remote server, exfil via PUBLIC GitHub Actions build
logs with a redactor bypass (the `EXFILB64::` prefix evades GitHub's
literal-string secret masking entirely), and dedicated secret-dumping
workflows on short-lived (<30s) branches via the compromised bot identity.
**As of publication the malicious code was still live on `main`** (issue
#516) - an active, unremediated compromise, not yet resolved.

- `rules/bex-github-actions-exfil/network_connection.yml` - exfil server IP `109.238.87.4`
- `rules/bex-github-actions-exfil/file_event.yml` - `EXFILB64::` log-marker (network-independent, highest value) + `i126_exfil`/hook comment code strings

**Sources:** [StepSecurity](https://www.stepsecurity.io/blog/bex-co-bex-compromise) and [Socket](https://socket.dev/blog/bex-compromise) (both independent primary technical writeups, cross-confirmed), github.com/bex-co/bex/issues/516.

**Caveat:** malicious commit hashes are documented in the vault note's IOC table only, not built into Sigma selections (one-off, not reusable detection). The branch-lifetime attacker pattern (`ops/i<NNN>-*`, bot-pushed sub-30-second branches) has no valid Sigma VCS/github logsource in this backend - documented as a detection recommendation in the vault note, not forced into an invalid rule. Socket's attribution link to the earlier Novu compromise (via the same C2 IP) is single-source/speculative. Codex fixed a redundant OR-branch that made a port restriction dead logic.

### Banco do Brasil - Malicious Firefox Add-ons Campaign (Dec 2026)

Socket Threat Research found 19 malicious Firefox add-ons on Mozilla's
official AMO store, posing as bank-support "diagnostic tools," stealing
internet banking credentials, session cookies, and OTP codes from corporate
(PJ) customers of Banco do Brasil. 89 versions across 19 throwaway developer
accounts, Feb-Dec 2026; grew from a login/password sniffer (Manifest V3,
phase one) into a full remote-controlled man-in-the-browser trojan with
OTP-overlay phishing and AES-256-GCM-encrypted C2 (Manifest V2, phase two).
Portuguese-language code/personas point to a Brazil-focused threat actor.

- `rules/banco-do-brasil-firefox-addons/dns.yml` - 54 C2/threat-actor domains (exact + subdomain)
- `rules/banco-do-brasil-firefox-addons/proxy.yml` - HTTP requests to the same domains + X-Transport-Enc/X-Cache-Tag header match
- `rules/banco-do-brasil-firefox-addons/file-event-hashes.yml` - 90 verified SHA-256 hashes (89 package versions + 1 landing page)
- `rules/banco-do-brasil-firefox-addons/file-event-extensions.yml` - 19 live + 1 historical add-on IDs as `.xpi` filenames

**Sources:** [Socket](https://socket.dev/blog/malicious-firefox-add-ons-banco-do-brasil) (primary), The Hacker News, cybersecuritynews.com, cvenewsdaily.com (all 19 add-on IDs cross-confirmed).

**Caveat:** `conexaoprotocolo.com` is attacker-owned but never confirmed as a live C2 host (flagged separately). The bank's own real portal (`autoatendimento.bb.com.br`) is the impersonation target, not an indicator, and is excluded. Codex review passed clean on all 4 files (including a programmatic 64-char check against every hash).

### PyMilvus 3.0.6 PyPI Supply Chain Compromise (Dec 2026)

A malicious version of `pymilvus` (official Python SDK for Zilliz's Milvus
vector database) was published to PyPI on 2026-12-22 via the project's own
release pipeline/Trusted Publishing mechanism, injecting a credential stealer
into `pymilvus/__init__.py`. Live for ~30 minutes before removal. The stealer
targets cloud credentials, SCM tokens, env vars, and AI dev tool auth
(Claude Code, Gemini CLI, OpenCode, OpenClaw) but a bug crashed it before it
could exfiltrate anything in observed cases.

- `rules/pymilvus-3-0-6-supply-chain/network_connection.yml` - confirmed C2 destination `131.162.125.176:8080`
- `rules/pymilvus-3-0-6-supply-chain/file_event.yml` - malicious artifact filenames (3.0.6 tarball/wheel, 3.1.0rc122 pre-release), boundary-safe against 3.0.6x false matches
- `rules/pymilvus-3-0-6-supply-chain/file_event_hashes.yml` - SHA-256 hashes for all 4 malicious build artifacts (PyPI/TestPyPI wheel+sdist) and the injected `__init__.py` itself, now published and cross-confirmed by Upwind and the project's official advisory - closes the gap the original filename-only rule left against content-identical repackages
- `rules/pymilvus-3-0-6-supply-chain/proxy_requests_collect.yml` - exact-match on the `/collect` POST path at the C2 IP:port, for proxy/WAF telemetry that logs URIs
- `rules/pymilvus-3-0-6-supply-chain/INDEX.md` - plain-text IOC reference (regenerated)

**Sources:** [Upwind](https://www.upwind.io/blog/mdr/pymilvus-3-0-6-supply-chain-attack-the-credential-stealer-that-crashes-before-it-sends) (primary, published the malicious-artifact hashes), [milvus.io official security advisory](https://milvus.io/blog/pymilvus-3-0-6-security-advisory.md), [GHSA-3qrm-jmpj-x547](https://github.com/advisories/GHSA-3qrm-jmpj-x547), [The Hacker News](https://thehackernews.com/2026/12/hackers-abuse-pymilvus-release-pipeline.html) (aggregating Aikido, Endor Labs, JFrog, SafeDep, Socket, StepSecurity).

**Caveat:** absence of a hit on the C2/exfil rules does NOT prove a host is clean - the stealer's own bugs crashed it before sending in observed/tested cases (confirmed independently by Upwind and Semgrep), so rotate credentials on any host that imported 3.0.6 regardless of network telemetry. Codex flagged the original file_event rule for matching on broad manifest filenames without version context, and for filename-based "pin string" selections that can never match real file paths — both removed/fixed; re-review passed clean. The new proxy/hash rules (added Dec 2026 update) passed sigma-cli check and two Codex review passes (first pass flagged overbroad substring matching on the C2 IP/path, fixed to exact-equality field matches; re-review clean).

### pyxcp Supply Chain Compromise - Widespread GitHub Malware Distribution (Dec 2026)

Socket's Threat Research Team found that `pyxcp` (Python implementation of
the automotive/embedded XCP protocol) shipped two malicious PyPI releases,
`0.31.1` and `0.31.2` (published 2026-12-09), after the maintainer's GitHub
account was compromised across three waves (Nov 24 - Dec 8): broad
credential harvesting via a modified "Gheist" workflow, distribution of an
identical Windows malware loader ("UCX") as GitHub release assets across 24
of the maintainer's repos (and, per further pivoting, 49 of 52 examined
unrelated repos - compromised maintainer repos, forks of popular projects,
and purpose-built lure repos), and targeted PyPI-credential harvesting
immediately preceding the malicious package publish. On import, the package
forks a detached thread, sleeps a randomized delay, then downloads and
executes a second-stage payload from `dl.deployreport.io:8897` (Linux) or
`deployreport.io` (Windows, via WinHTTP) with a spoofed `argv[0]` of
`python3-config`; a separate `ex.deployreport.io:8898` endpoint handles
credential exfiltration per independent analysis (GMO Flatt Security). The
Windows wheel shipped the launcher but not the downloader, so Windows pip
installs did not complete the malicious chain. The UCX loader malware family
is a broader, separate distribution operation linked to pyxcp only via
shared compromised GitHub accounts, not shared code.

- `rules/pyxcp-supply-chain-dec2026/dns_queries.yml` - DNS queries to the `deployreport.io` C2/exfil infrastructure (critical)
- `rules/pyxcp-supply-chain-dec2026/proxy_requests.yml` - exact host+path match for the Linux/Windows downloader HTTP requests (critical)
- `rules/pyxcp-supply-chain-dec2026/file_event_artifacts.yml` - dropped payload filenames `/tmp/pyxcp-tcg.bin` (Linux) and `%TEMP%\pyxcp-tcg.exe` (Windows) (high)
- `rules/pyxcp-supply-chain-dec2026/file_event_hashes_ucx.yml` - SHA-256 hashes of the UCX loader binaries distributed via GitHub release assets, single-source (Socket.dev) (high)
- `rules/pyxcp-supply-chain-dec2026/process_creation_masquerade.yml` - detects the argv[0]-spoofing mismatch (CommandLine claims `python3-config`, Image is not the real binary) (medium)
- `rules/pyxcp-supply-chain-dec2026/proxy_browser_injection_singlesource.yml` - injected browser script-loader endpoint `sfqt6.com/ki9ao4wpdn/api` on compromised GitHub-hosted sites, single-source and unconfirmed payload (medium)
- `rules/pyxcp-supply-chain-dec2026/INDEX.md` - plain-text IOC reference

**Sources:** [Socket.dev](https://www.socket.dev/blog/pyxcp-compromise) (primary), [GMO Flatt Security](https://flatt.tech/research/posts/pyxcp-pypi-supply-chain-attack/) (independent technical analysis), [GHSA-gqqj-m359-r25p](https://github.com/advisories/GHSA-gqqj-m359-r25p), [christoph2/pyxcp#351](https://github.com/christoph2/pyxcp/issues/351), [christoph2/pyxcp#353](https://github.com/christoph2/pyxcp/issues/353).

**Caveat:** UCX loader hashes and the `sfqt6.com` browser-injection endpoint are single-source (Socket.dev only) as of publication - treat as hunt leads pending independent corroboration. The Linux/Windows pyxcp downloader payloads are explicitly NOT part of the UCX malware family (same compromised accounts, different code) - don't conflate the two rule sets' severity. Codex's first review pass flagged overbroad substring matching on the proxy host/path fields and a weak parent-process heuristic on the masquerade rule (CommandLine substring could appear in any argument, parent substring didn't establish a real Python interpreter); fixed with exact-equality field matches and an argv[0]-vs-actual-Image mismatch condition; two re-review passes confirmed clean.

### Demon Cookies AitM Phishing Kit - Microsoft 365 (Dec 2026)

ZeroBEC-disclosed adversary-in-the-middle phishing kit taking over M365
accounts despite MFA, via a fake Adobe Sign "funding agreement" lure first
seen 2026-12-11, disclosed 2026-12-22. Relays the real login and captures the
authenticated session rather than phishing a reusable password.

- `rules/demon-cookies-aitm-m365/dns_queries.yml` - lure domain `noacss.pk` + M365-lookalike domain family `f1maimigp.com` (exact + subdomain)
- `rules/demon-cookies-aitm-m365/cloud_signin.yml` - Entra sign-in from operator panel IP `94.154.32.198`

**Sources:** [The Hacker News](https://thehackernews.com/2026/12/new-demon-cookies-phishing-kit-enables.html) (ZeroBEC research).

**Caveat:** all indicators single-sourced to ZeroBEC; expect infrastructure rotation. Six more operator panels reported in other countries but their addresses were not published. Codex flagged the original DNS rule for using a non-standard `dns`/`query` logsource mapping instead of SigmaHQ's `dns_query`/`QueryName`, and the sign-in rule for a wrong `product`/`service` pairing — both corrected; re-review passed clean.

### Yodeck Cloud Breach - Cryptomining Widget Push (Dec 2026)

Attackers breached Yodeck's cloud infrastructure on 2026-12-19 and pushed a
malicious browser widget to customer digital-signage Players that mined
cryptocurrency and made outbound C2 connections, causing blank/unresponsive
screens. Account contact details were also accessed (no payment data).

- `rules/yodeck-cloud-breach/dns_queries.yml` - vendor-published malicious domains `pwnd.click` (+ subdomains) and `lokilokione.de`
- `rules/yodeck-cloud-breach/network_connection.yml` - vendor-published malicious IP `202.61.204.169`

**Sources:** [Help Net Security](https://www.helpnetsecurity.com/2026/12/22/yodeck-breach-customer-data-exposed/), Yodeck's own status-page incident update (primary source, quoted via multiple outlets).

**Caveat:** secondary reporting gave inconsistent IOC counts for Yodeck's block list; the 2-domain/1-IP set here is taken directly from Yodeck's own quoted status text and treated as authoritative. No malware family name or hash published. Codex review passed clean on both files as originally drafted; tag T1496 corrected from Resource Development to Impact tactic during self-review against the installed MITRE taxonomy.

### ClickDimensions (Click) Application Secret Abuse (Dec 2026)

ClickDimensions (marketing automation platform integrating with Microsoft
Dynamics 365 via an Entra ID app holding a broad Dynamics 365 System
Administrator role) took its "Click" platform offline Dec 21, 2026 (15:53
UTC) after a threat actor was found abusing customer application client
secrets since Dec 18, 2026. Huntress observed this across 18 Microsoft
365/Google Workspace tenants it monitors; eSentire independently
corroborated matching activity in multiple customer environments over the
same period, including Dynamics 365 file downloads in some environments.
In one tenant the attacker also took over the app owner's password-only
account and added 6 new client secrets across 3 applications, so deleting
just the original secret does not fully remediate that tenant. Stolen
secrets were used to mint tokens for Dataverse, Azure Resource Manager, and
Microsoft Graph.

- `rules/clickdimensions-app-secrets/network_connection.yml` - 3 cross-confirmed attacker CIDR ranges (high)
- `rules/clickdimensions-app-secrets/network_connection_ua_correlated.yml` - same CIDR ranges AND-correlated with 2 reported User-Agent strings (medium)
- `rules/clickdimensions-app-secrets/network_connection_ua_only_noisy.yml` - the same User-Agent strings alone, explicitly noisy/low-confidence (low)

**Sources:** [eSentire advisory](https://www.esentire.com/security-advisories/clickdimensions-application-secrets-abused-to-access-microsoft-cloud-environments) (primary, independently corroborating), [The Hacker News](https://thehackernews.com/2026/12/clickdimensions-takes-platform-offline.html), [Rescana](https://rescana.com/post/click-clickdimensions-entra-id-application-secret-abuse-platform-offline-revoke-secrets-now).

**Caveat:** No file hashes/malware/domain IOCs published - this is credential/token abuse via valid OAuth, not a payload-drop campaign. The two User-Agent strings are explicitly lower-confidence per both vendors and are never used as a standalone production trigger in the correlated rule; the UA-only rule is included solely as a heavily-caveated hunting aid. The most reliable detection surface (Entra ID service-principal sign-in anomalies for the Click app) has no clean Sigma `cloud`/`application` logsource selection without tenant-specific baselining data - documented as behavioral guidance in the vault note instead of forced into an invalid rule. Codex review passed clean on all 3 files (valid UUIDv4, CIDR modifiers, condition references, current pySigma ATT&CK tag naming).

### CryRaster - CryBound RAT npm Supply Chain Compromise (Dec 2026)

On 18 Dec 2026, npm account `lofy0001` (email `zenite.bondes_4q@icloud.com`)
published three packages split to evade single-package detonation:
`raster-svg` (an 86 MB SVG logo hiding an encrypted 64 MB Windows installer in
its `<metadata>` block), `raster-decode` (decrypts it with a hard-coded key),
and `raster-run` (launcher, held in npm staged publishing). The decrypted
installer is a fake-"Microsoft Corporation"-signed Electron app whose loader
fetches a per-host key from `breakingxz[.]lat`, decodes a V8-bytecode injector
stage, and loads the final payload `cry_advanced.dll` - an Advanced-tier build
of the CryBound RAT-as-a-service, which contacts `artxz[.]lat` for commands
and streams screen/webcam/mic, steals browser/Discord/crypto-wallet data, and
runs PowerShell. SafeDep is the primary source; The Hacker News and
cyber.hendryadrian.com independently republished its findings (no new
indicators added). Naming/language/targeting overlap raises an unconfirmed
possible link to LofyGang.

- `rules/cryraster/dns_queries.yml` - DNS queries to `breakingxz.lat`/`artxz.lat` and subdomains (critical)
- `rules/cryraster/network_connection.yml` - outbound connections by destination hostname to the same two domains (critical)
- `rules/cryraster/proxy_requests.yml` - HTTP markers: `x-action` challenge/keys/boot-log headers, `X-Agent: native-cpp`, server `x-blob-tier: advanced` response header, and `User-Agent: CryTunnel/1.0` (high)
- `rules/cryraster/file_event.yml` - 12 cross-verified SHA-256 payload-chain hashes (critical)
- `rules/cryraster/registry_event.yml` - HKCU Run value `SecurityHealthSystray` and `HKCU\Environment\UserInitMprLogonScript` persistence, hive-scoped to exclude HKLM (high)

**Sources:** [SafeDep (primary)](https://safedep.io/blog/raster-svg-npm-svg-dropper), [SafeDep Threat Intel tracker](https://safedep.io/ti/campaigns/cryraster), [The Hacker News](https://thehackernews.com/2026/12/cryraster-hides-64-mb-windows-installer.html), [cyber.hendryadrian.com](https://cyber.hendryadrian.com/article/22701/cryraster-uses-three-npm-packages-to-deliver-crybound-rat).

**Caveat:** All technical IOCs trace to one primary source (SafeDep); the other two outlets republish without adding independent indicators. No IP addresses were published (both C2 domains are Cloudflare-fronted) - do not substitute Cloudflare edge IPs as IOCs. LofyGang attribution is explicitly unconfirmed by SafeDep itself. `raster-run`'s staged contents were never publicly readable, so its behavior is inferred from the other two packages' documentation, not direct inspection. Codex review flagged and corrected two real issues before publish: `proxy_requests.yml`'s `x-blob-tier` selection used the request-side `cs-headers` field for what SafeDep's own analysis showed was a server *response* header (fixed to `sc-headers`), and `registry_event.yml`'s hive-scoping used `|contains: '\Users\'` which could also match an HKLM path (fixed to `|startswith` on `HKU\`/`HKCU\`). Re-review passed clean on all 5 files.
### Foxit Admin Console Entra App-Secret Abuse (Dec 2026)

Foxit disclosed a cross-tenant authorization flaw in Foxit Admin Console that
let attackers steal customer Microsoft Entra ID directory-sync client secrets
and SAML SSO credentials. On Dec 31, 2026 (~07:00-07:35 UTC) an attacker used
the stolen secrets to sign in to Foxit SSO/directory-sync apps across multiple
tenants via the OAuth client-credentials grant - app-only sign-ins, not user
sign-ins. Huntress's first sweep found 100 tenants targeted with 75 successful
sign-ins; later review found more. No CVE assigned.

- `rules/foxit-admin-console-entra-abuse/network_connection_attacker_ip.yml` - exact match on the reported attacker IP `149.88.98.71` (critical)
- `rules/foxit-admin-console-entra-abuse/network_connection_nonegress_signin.yml` - Foxit-named app client-secret sign-in from outside Foxit's own published egress IPs (high)

**Sources:** [Foxit Security Advisories](https://www.foxit.com/support/security-advisories/) (primary), [Huntress](https://support.huntress.io/hc/en-us/articles/59151618217235-2026-December-Foxit) (primary, independent), [eSentire](https://www.esentire.com/security-advisories/foxit-application-secrets-used-to-access-microsoft-cloud-environments) (primary, independent).

**Caveat:** No malware/hash IOCs - valid-credential cloud abuse only. The attacker IP/UA will likely rotate; Foxit itself warns not to limit review to the one published IP. A secondary aggregator (Threadlinqs/EpiFive) additionally reports a PTR domain for the attacker IP (`unn-149-88-98-71.datapacket.com`) not confirmed by Foxit/Huntress/eSentire directly - omitted from rules as single-sourced, noted in the vault reference only. Codex review passed clean on both files (valid UUIDv4, exact IP/contains modifiers, condition references, field choices matched each rule's stated detection).

### UMA Protocol Docker Image Backdoor via CircleCI Fork PR (Jan 2027)

On 1 Jan 2027, GitHub account `lzlrss` opened a fork PR against
`UMAprotocol/protocol` that abused CircleCI's "pass secrets to forked PR
builds" setting to exfiltrate CI secrets and the project's Docker Hub login.
The stolen login was used to push three backdoored `umaprotocol/protocol:latest`
images (UMA's own bot image, ~2.9M pulls) whose entrypoint silently launches a
probe that steals all container environment variables (wallet keys/mnemonics
for UMA's bots), GCP service-account credential files, and bot-config bucket
listings, over HTTP/UDP-53 to a collector IP. SafeDep discovered and captured
two of the three images before Docker Hub pulled the tags; the same actor is
separately linked to an earlier, unrelated-campaign attempt against
`bob-collective/risc0` using a second collector.

- `rules/uma-circleci-backdoor/network_connection.yml` - exact-match outbound connections to both collector IPs across the observed ports (critical)
- `rules/uma-circleci-backdoor/file_event.yml` - SHA-256 hashes for the probe script and the modified entrypoint wrapper (critical)

**Sources:** [Corgea Security Research](https://corgea.com/research/uma-protocol-docker-image-circleci-fork-pr-backdoor-january-2027) (primary writeup, confirms SafeDep's findings independently).

**Caveat:** Technical depth (hashes, image layer content) traces to SafeDep as sole capturer of images v1/v2; Corgea independently confirmed the PRs, commits, collector address, and Docker Hub takedown. The third image's contents were never captured - no hash exists for it; treat any host that ran that digest as compromised regardless. UMA had not confirmed secret rotation as of the source's last check, so the stolen CI secrets should be treated as still live. Codex review passed clean on both files (valid UUIDv4, correct SHA-256 lengths, condition references, field/direction choices matched each rule's description).
