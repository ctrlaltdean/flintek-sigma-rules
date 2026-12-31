# rpg-stealer-macos — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event_hashes.yml — RPG Stealer macOS - Known Payload and Plist File Hashes

**Hashes:**
- `7e98217bc7fa74ccfcff44d1a832b1885e6fa6dae9e619fe26bcd7e210d70ca8`
- `f4186e6cfd951ca37d0395a75485ef252c7c1cb9daebe07820d2239627e06ad1`
- `39cc4d67ab53defefa3a2ae109142a5be0522b10f296b5f3c26b17d14e5d0955`
- `8242622618c5b9911f8a09fa91338bd0f17c0fc1b2291e0c23b2179b502159a3`
- `d75d8e716733d21fe0b2724b1564c4bc2883c2700c21524c4578c8ff135fdedf`
- `d965355b33cfbc7e22d085dfadece22da0dfc8e8c953d65ef09ef3c2eacceb0f`

## file_event_persistence.yml — RPG Stealer macOS - Dropped Files and Apple-Impersonating LaunchAgent

**TargetFilename:**
- `/Library/Application Support/Chrome.Updater/Chrome.Updater.app`
- `/Library/Application Support/com.apple.systemservices.launcher/System Services.app`
- `/Library/LaunchAgents/com.apple.systemservices.launcher.plist`
- `/Library/LaunchAgents/Chrome.Updater.plist`
- `/Library/Application Support/Chrome.Updater/.instance.json`
- `/Library/Application Support/Chrome.Updater/.agent.lock`
- `/Library/Application Support/Chrome.Updater/checkpoints/`
- `/Library/Logs/Chrome.Updater.log`
- `/Library/HTTPStorages/Chrome.Updater/`

## network_connection.yml — RPG Stealer macOS - C2 Network Connection

**DestinationIp:**
- `196.251.107.17`

**DestinationPort:**
- `8443`

## process_creation.yml — RPG Stealer macOS - Initial Access ClickFix Command and Agent Execution

**CommandLine:**
- `curl`
- `196.251.107.17:8443`
- `Chrome.Updater --daemon`
- `Chrome.Updater --fda-probe`
- `Chrome.Updater --notes-worker`
- `pkill -f -- --user-data-dir=.*hvnc_`
- `pkill -f -- --user-data-dir=.*(ckd|ckdlink)_`

## Sources

- https://www.jamf.com/blog/rpg-stealer-signed-macos-stealer/
- https://www.dugganusa.com/post/rpg-stealer-mac-fake-chrome-update-check-two-folders
- https://thehackernews.com/2026/12/new-macos-rpg-stealer-poses-as-chrome.html
