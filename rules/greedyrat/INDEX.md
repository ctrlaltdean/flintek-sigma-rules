# greedyrat — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — GreedyRat Botnet - C2 and Infrastructure Domain Resolution

**query:**
- `aibigdatausa.com`
- `iot.pansy.pw`
- `emqx.supbox.net`
- `daem12138.com`
- `nas-lh.com`
- `dfa.tg56789.com`
- `.aibigdatausa.com`
- `.iot.pansy.pw`
- `.emqx.supbox.net`
- `.daem12138.com`
- `.nas-lh.com`
- `.dfa.tg56789.com`

## file_event.yml — GreedyRat Botnet - Known Downloader Payload Hash

**Hashes:**
- `98c858fdedc7f042a620288b27ad70d2`
- `046c07a326c3082e2bb55646f9b974d3`
- `45ee3caf8a79f326e2f5f76c0f5281bb`

## network_connection.yml — GreedyRat Botnet - MQTT C2 Network Connection

**DestinationIp:**
- `38.46.222.130`

**DestinationPort:**
- `1884`

## Sources

- https://blog.xlab.qianxin.com/greedyrat-turns-android-tv-boxes-into-a-money-printing-cloud-phone-farm-proxyjacking-empire
- https://thehackernews.com/2026/11/greedyrat-botnet-turns-hijacked-android.html
