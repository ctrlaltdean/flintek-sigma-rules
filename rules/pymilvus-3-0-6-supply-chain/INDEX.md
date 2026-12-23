# pymilvus-3-0-6-supply-chain — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — PyMilvus 3.0.6 Malicious Package Version Present

**TargetFilename:**
- `pymilvus-3.0.6.tar.gz`
- `pymilvus-3.0.6-`
- `pymilvus-3.1.0rc122`

## network_connection.yml — PyMilvus 3.0.6 Supply Chain Stealer C2 Callout

**DestinationIp:**
- `131.162.125.176`

**DestinationPort:**
- `8080`

## Sources

- https://thehackernews.com/2026/12/hackers-abuse-pymilvus-release-pipeline.html
- https://www.jfrog.com/blog/
