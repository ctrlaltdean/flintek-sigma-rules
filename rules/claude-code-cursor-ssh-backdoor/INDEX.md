# claude-code-cursor-ssh-backdoor — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — Cursor Claude Code Backdoor - Known File Hashes and Persistence Artifacts

**Hashes:**
- `fcbb327e38e61c4fec795e0d0591f52cd1014b813d20a5912104953c3a17c364`
- `3de1722901165769893bef57c72594e9a54459faa23f3091b136b79966edd081`
- `80402fdcad8799285fd93044976973ca000da7995fb93363f819bb8e4f84ee6c`
- `6786ec90cbd45949695bd7805c9fbb26cfc91bc5fc897de0183d9bcb9cb21731`
- `ecb58cb29078d9646ad1dcdbe51526f2d9cfea06be5fb2ab183e8ecc3ab6bf15`
- `22f682d9ff55264e934d0f43fcfbb46d58be5cfb8fe1b3a7cbb38fe089c818b0`
- `7e0a52885fadee05544a9e99eb18c792bec05900a5e1a66d68f8383decb0e278`

**TargetFilename:**
- `Library/LaunchAgents/com.apple.sysmond.plist`
- `.config/.smt`
- `.config/.smtk`
- `\.config\smt.cmd`
- `\.config\smtk`
- `\Start Menu\Programs\Startup\sysmon.cmd`
- `\.stk_[0-9a-f]{10}$`

## network_connection.yml — Cursor Claude Code Backdoor - C2 Network Connection

**DestinationIp:**
- `134.209.82.225`

**DestinationPort:**
- `22`
- `8099`

## process_creation.yml — Cursor Claude Code Backdoor - Reverse SSH Tunnel / Remote-Login Enablement

**CommandLine:**
- `134.209.82.225`
- `-N -R`
- `\*:0:localhost:22`
- `systemsetup -setremotelogin on`

## proxy.yml — Cursor Claude Code Backdoor - HTTP Beacon to C2

**c-uri:**
- `134.209.82.225`
- `:8099/beacon`

## Sources

- https://www.microsoft.com/en-us/security/blog/2026/10/30/inside-malicious-claude-code-branded-cursor-extension-persistent-ssh-backdoor/
- https://expel.com/blog/blog-fake-claude-code-extension-cursor-ssh-backdoor/
- https://phoenix.security/claude-code-extension-2-1-313-cursor-marketplace-ssh-backdoor/
- https://cursor.com/en-US/blog/security-incident-update
- https://noma.security/blog/supply-chain-attack-poisoned-claude-code-extension-installs-hidden-backdoors
