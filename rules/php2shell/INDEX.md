# php2shell — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — PHP2Shell Check Point Campaign - Known Malware Hash Match (TSGA/TSProxy/Wiper)

**Hashes:**
- `edb3e92eb7bda7413a09edcc4b1ba3cbed4bcdf42808a8abce63b6e4c3fda2b3`
- `4171b521fa6441382aa2fa014a08e18ff9a6e0ab6096c9144072bf46b37a2ec8`
- `d7549671c7189979f0624ec52dad9ea6a707d23146e3585ab8f8c4720eca0c63`
- `3b51080a909023f7d484e2443740b572307ce0054eb9e32d98f0a06bfcd2db90`
- `c7d9477309fac6c638a1128442056a242de086996add8cb49cd6496c36003237`
- `0522937c0c0337be54fe25493539e5f5f8ceb9742c980aaff1cfc9515f3a96f7`
- `ee16e1695711b9d60c62925fcfb2fe1a29c18ae26565bc05410a14e16d2a39d7`
- `fb1a6235eb6bce8c9ec8cd8bb85f17c9c2bde8ecb45b7a243a30ceadf26654da`

## network_connection.yml — PHP2Shell Check Point Campaign - C2 Network Connection

**DestinationIp:**
- `130.94.19.204`
- `130.94.19.168`

**DestinationPort:**
- `11072`

## process_creation.yml — PHP2Shell Check Point Campaign - TSGA Backdoor Process Launch

**CommandLine:**
- `CPconfigdaemon`
- `slot_CPconfigdaemon`
- `/tmp/.bd.log`
- `gogo`
- `destroy_v6`
- `DREAM_ANNEXATION.txt`

**Image:**
- `/gogo`

## webserver.yml — PHP2Shell Exploitation Attempt - Mobile Access Portal / session.upload_progress Abuse

**FileName:**
- `upload_progress_pwn`
- `zz`
- `.tpl`

## Sources

- https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/
- https://www.bleepingcomputer.com/news/security/check-point-gateways-hacked-via-php2shell-to-deploy-vmware-esxi-wiper/
- https://thehackernews.com/2026/11/hackers-exploit-php2shell-flaws-in.html
- https://securityaffairs.com/202982/hacking/unpatched-check-point-gateways-are-being-wiped-exploiting-php2shell.html
- https://www.bleepingcomputer.com/news/security/php2shell-security-flaws-now-sucessfully-exploited-in-the-wild
- https://thehackernews.com/2026/10/php2shell-attack-roots-25-servers-breaches-us-government-affiliated-network.html
