# pymilvus-3-0-6-supply-chain — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — PyMilvus 3.0.6 Malicious Package Version Present

**TargetFilename:**
- `pymilvus-3.0.6.tar.gz`
- `pymilvus-3.0.6-`
- `pymilvus-3.1.0rc122`

## file_event_hashes.yml — PyMilvus 3.0.6 Supply Chain Stealer - Malicious Artifact Hash Match

**Hashes:**
- `cb09b05151f251c0daa552122b8e9a61922ff305102dc9ffdd46d9973daaed8d`
- `c85afda291f2f942f4d6972b7085cfd04837abcb6c377c01f8c2f8b5096d98ab`
- `cb2b3a5202adb4697b5ec2b85310af81c3b7a9b9d92d815ec238005eefe99fc3`
- `cf5bc9b43dd522ab3daa7034a44003d08ca86b3e5ac217dbd1afbe562c30f607`
- `4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef`

## network_connection.yml — PyMilvus 3.0.6 Supply Chain Stealer C2 Callout

**DestinationIp:**
- `131.162.125.176`

**DestinationPort:**
- `8080`

## proxy_requests_collect.yml — PyMilvus 3.0.6 Supply Chain Stealer - C2 Collection HTTP POST Path

**r-ip:**
- `131.162.125.176`

**c-uri:**
- `/collect`

## Sources

- https://thehackernews.com/2026/12/hackers-abuse-pymilvus-release-pipeline.html
- https://www.upwind.io/blog/mdr/pymilvus-3-0-6-supply-chain-attack-the-credential-stealer-that-crashes-before-it-sends
- https://milvus.io/blog/pymilvus-3-0-6-security-advisory.md
- https://github.com/advisories/GHSA-3qrm-jmpj-x547
- https://github.com/milvus-io/pymilvus/issues/4037
- https://www.jfrog.com/blog/
