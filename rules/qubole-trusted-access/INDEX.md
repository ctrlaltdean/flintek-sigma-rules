# qubole-trusted-access — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## cloudtrail-assumerole-primary-principal.yml — Qubole Trusted Access Attack - AssumeRole by Confirmed Malicious IAM Principal

**eventSource:**
- `sts.amazonaws.com`

**userIdentity.principalId:**
- `AIDA3W7DIFLYOLTK63SFS`

## cloudtrail-assumerole-quiam-session.yml — Qubole Trusted Access Attack - AssumeRole with quiam- Role Session Name

**eventSource:**
- `sts.amazonaws.com`

## cloudtrail-assumerole-secondary-principal-known-ip.yml — Qubole Trusted Access Attack - AssumeRole by Secondary Principal from Known Attacker Infra

**eventSource:**
- `sts.amazonaws.com`

**userIdentity.principalId:**
- `AIDAJYRRH5Y3A7AAJM2HW`

**sourceIPAddress:**
- `45.83.220.211`
- `57.129.54.120`
- `185.209.199.73`

## cloudtrail-known-malicious-ip.yml — Qubole Trusted Access Attack - CloudTrail Activity from Known Attacker Infrastructure

**sourceIPAddress:**
- `45.83.220.211`
- `57.129.54.120`
- `185.209.199.73`

## cloudtrail-trufflehog-getcalleridentity.yml — Qubole Trusted Access Attack - TruffleHog Credential Validation via GetCallerIdentity

**eventSource:**
- `sts.amazonaws.com`

## Sources

- https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild
- https://www.csoonline.com/article/4246780/qubole-supply-chain-attack-exposed-aws-entra-id-and-okta-credentials.html
- https://securitypointbreak.com/2026/11/09/qubole-aws-cross-account-supply-chain-attack/
