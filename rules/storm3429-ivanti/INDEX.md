# storm3429-ivanti — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## cloud_identity_confirmed_ip_signin.yml — Storm-3429 Entra ID Sign-In From Confirmed Malicious Ivanti-Linked IP

**IPAddress:**
- `43.129.162.44`
- `43.132.115.221`
- `43.132.131.52`
- `43.132.192.10`
- `43.132.193.105`
- `43.132.198.185`
- `43.135.15.21`
- `43.135.19.148`
- `43.135.41.35`
- `43.135.87.132`
- `43.154.207.124`
- `43.159.193.195`
- `43.162.132.81`
- `43.162.133.89`
- `43.162.217.241`
- `101.32.72.225`
- `101.32.76.2`
- `101.32.202.214`
- `101.32.207.229`
- `119.28.10.96`
- `124.156.107.54`
- `129.226.67.248`
- `150.109.104.46`
- `43.135.107.74` (added 2026-12-23)
- `43.135.107.146` (added 2026-12-23)

## network_connection.yml — Storm-3429 Ivanti ITSM Credential Abuse - Confirmed Malicious IP Network Connection

**DestinationIp:**
- `43.129.162.44`
- `43.132.115.221`
- `43.132.131.52`
- `43.132.192.10`
- `43.132.193.105`
- `43.132.198.185`
- `43.135.15.21`
- `43.135.19.148`
- `43.135.41.35`
- `43.135.87.132`
- `43.154.207.124`
- `43.159.193.195`
- `43.162.132.81`
- `43.162.133.89`
- `43.162.217.241`
- `101.32.72.225`
- `101.32.76.2`
- `101.32.202.214`
- `101.32.207.229`
- `119.28.10.96`
- `124.156.107.54`
- `129.226.67.248`
- `150.109.104.46`
- `43.135.107.74` (added 2026-12-23)
- `43.135.107.146` (added 2026-12-23)

**SourceIp:**
- `43.129.162.44`
- `43.132.115.221`
- `43.132.131.52`
- `43.132.192.10`
- `43.132.193.105`
- `43.132.198.185`
- `43.135.15.21`
- `43.135.19.148`
- `43.135.41.35`
- `43.135.87.132`
- `43.154.207.124`
- `43.159.193.195`
- `43.162.132.81`
- `43.162.133.89`
- `43.162.217.241`
- `101.32.72.225`
- `101.32.76.2`
- `101.32.202.214`
- `101.32.207.229`
- `119.28.10.96`
- `124.156.107.54`
- `129.226.67.248`
- `150.109.104.46`
- `43.135.107.74` (added 2026-12-23)
- `43.135.107.146` (added 2026-12-23)

**Excluded (not treated as indicators):** `20.190.144.170`, `40.126.35.153` — Ivanti
published these 2026-12-23 but both fall inside Microsoft's own published
Azure/Entra sign-in IP ranges per Nomios/cybersecurity.guru. Investigate matches
for context only; do not block or treat as confirmed-malicious.

## Sources

- https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US
- https://www.nomios.co.uk/news-blog/ivanti-itsm-incident-nomios-soc-findings-guidance/
- https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html
- https://x.com/MsftSecIntel/status/2135135786915807389
- https://cybersecurity.guru/news/ivanti-itsm-cloud-attack-rotate-secrets
