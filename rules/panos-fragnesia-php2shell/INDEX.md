# panos-fragnesia-php2shell — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — PAN-OS Fragnesia PHP2Shell - Webshell and Persistence File Artifacts

**TargetFilename:**
- `/unauth/php/change_password.php`
- `/usr/local/lib/.panops/`
- `/etc/rc.local`
- `/etc/rc.d/rc.local`
- `/pan-ops-init.service`

## network_connection.yml — PAN-OS Fragnesia PHP2Shell - Reverse Tunnel to Attacker VPS

**DestinationIp:**
- `130.94.67.235`

**DestinationPort:**
- `8080`
- `23522`

## process_creation.yml — PAN-OS Fragnesia PHP2Shell - Web Server Account Invoking su or iox Tunnel

**Image:**
- `/su`
- `/iox`
- `\iox.exe`

**CommandLine:**
- `tun.sh`
- `proxy`
- `socks`

## webserver.yml — PAN-OS Fragnesia PHP2Shell - Oversized Multipart POST to Management Interface

**cs-uri-stem:**
- `change_password.php`

## Sources

- https://intel.threadlinqs.com/threat/TL-2026-6841
- https://hunt.io/blog/inside-the-php2shell-arsenal
- https://securityboulevard.com/2026/11/php2shell-a-network-edge-risk-playbook
- https://hunt.io/blog/php2shell-honeypot-shells-root-palo-alto-firewalls
- https://security.paloaltonetworks.com/PAN-SA-2026-0015
- https://threataft.com/articles/palo-alto-panos-fragnesia-php2shell-root-chain
