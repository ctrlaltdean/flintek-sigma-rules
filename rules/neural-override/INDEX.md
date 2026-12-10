# neural-override — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — Neural Override RAT - Known Build File Hash Match

**Hashes:**
- `7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e`
- `e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9`
- `cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0`
- `fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1`
- `bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d`
- `5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657`

## process_creation.yml — Neural Override RAT - SystemHelper Persistence and Execution

**Image:**
- `\SystemHelper.exe`
- `\schtasks.exe`

**CommandLine:**
- `/create`
- `SystemHelper`
- `scada_commander.py`
- `--command shutdown`

## proxy.yml — Neural Override RAT - Telegram C2 Webhook via manybot.io

**c-uri:**
- `://manybot.io/webhook/7122631458/`

## Sources

- https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
- https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-09-15-Neural-Override-AI-Orchestrated-RAT.txt
