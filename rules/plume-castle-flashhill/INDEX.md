# PLUME CASTLE / FLASHHILL - Plain-Text IOC Index

Campaign: PLUME CASTLE (formerly UNC6851; overlaps with Microsoft's
Storm-2562), a suspected PRC-nexus cyber espionage cluster. Reported by
Google Threat Intelligence Group (GTIG) / Mandiant on Dec 10, 2026.
Exploited Microsoft SharePoint CVE-2026-56164 as a zero-day (May 2026,
patched July 2026) and deployed the FLASHHILL FreeBSD bootkit against
Citrix NetScaler appliances, which survives reboots, configuration resets,
AND firmware upgrades. On Windows hosts, operated primarily via the
memory-only COLDSTART .NET post-exploitation framework.

**IMPORTANT CAVEAT:** Google gated the full GTI IOC collection (additional
hashes, domains, and infrastructure) behind VirusTotal registered-user
access. Everything below is only the subset of indicators GTIG published
openly in the blog post; it is NOT the complete indicator set. No public
C2 domain list was identified in open reporting - the campaign's
openly-publishable indicators are overwhelmingly host/file-path based, not
network-based (aside from the "suspected obfuscation network" IPs below).

## file_event.yml - NetScaler FLASHHILL/SMOKEHILL/WINDHILL file artifacts
- /flash/boot/loader (replaced bootloader - FLASHHILL)
- /flash/boot/loader.bak (SMOKEHILL's upgrade-survival backup)
- /flash/nsconfig/.sigchk.disabled (NetScaler signature verification disabled)
- /netscaler/nsstart.sh (NetScaler Startup script part 1, tampered)
- /netscaler/nsstartpe.sh (NetScaler Startup script part 2, tampered)
- /var/python/bin/sh (SUID root shell, FLASHHILL v1.1 variant)
- /var/python/bin/pyrs (SUID root shell, FLASHHILL NS1.2 variant)
- /var/netscaler/logon/LogonPoint/Logon.htm (webshell drop, v1.1 variant)
- /var/netscaler/gui/vpn/mtmedia.html (webshell drop, NS1.2 variant)
- /etc/httpd.conf (tampered: php_flag engine off and Require all denied commented out)
- mod_auth_main.so (WINDHILL Apache module backdoor, exports authnx_module)

## network_connection_obfnet.yml - Suspected obfuscation network (OBF) source IPs
LOW-MEDIUM confidence - GTIG itself labels these "suspected"; likely
compromised SOHO routers/residential proxy exits, not dedicated actor infra.
104.175.8.179, 104.190.218.248, 104.195.140.74, 104.33.27.217,
104.34.182.166, 108.204.95.81, 134.215.20.85, 136.25.55.216, 136.30.3.71,
141.134.17.224, 142.196.99.19, 149.75.160.10, 162.221.31.13, 2.249.119.198,
204.57.248.246, 24.113.137.50, 50.246.30.1, 76.132.44.17

## proxy_sharepoint_exploit.yml - CVE-2026-56164 exploitation request pattern
- HTTP POST to /_layouts/15/addgallery.aspx
- Chained with /_layouts/15/ToolPane.aspx (Edit Mode)
- Related webshell artifacts (not separately ruled - require code-level
  detection, documented here for hunting): PEATWIRE (/_layouts/15/SignOut.aspx,
  request-id header GUID check), FLOATWIRE (StoreFront logout_aspx, Sec-Ch-Ua-Mobile
  header token), PHASEWIRE (global.asax, request-id: 1 header, AES-128 body)

## process_access_coldstart_lsass.yml - COLDSTART LSASS credential theft
- SourceImage w3wp.exe or wsmprovhost.exe accessing TargetImage lsass.exe
  (Sysmon Event ID 10 / ProcessAccess)
- NOTE: COLDSTART itself (the memory-only .NET framework) has NO reliable
  static/file signature and is explicitly NOT covered by a log-based Sigma
  rule here - GTIG's guidance is that hunting for COLDSTART requires memory
  forensics / EDR memory scanning with their published YARA rules, not SIEM
  log correlation. This Sigma rule only covers the one concretely
  log-visible behavioral side effect (LSASS access from the hijacked
  worker process).

## Sources
- https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
- https://thehackernews.com/2026/12/sharepoint-0-day-exploited-2-months-pre.html
- https://securityaffairs.com/205275/apt/sharepoint-zero-day-exploited-two-months-before-patch-as-hackers-compromise-netscaler-firewalls.html
- https://thehackernews.com/2026/07/cisa-adds-exploited-sharepoint-rce-zero.html
