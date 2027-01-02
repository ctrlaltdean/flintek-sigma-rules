# uma-circleci-backdoor — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — UMA Protocol CircleCI Backdoor Probe File Hashes

**TargetFilename:**
- `/scripts/.probe.js`
- `/protocol/scripts/runCommand.sh`

**Hashes:**
- `67277D0F9B6FB116D693A6D2CE42E4F7E39411BC4AC4890A8B455438E638D6A9`
- `260EF91BCD0710F17D5B3473A79BDA1C7B726F5657D21298802ABF69D5B42A32`
- `96CD77F8280B12C014D9557AFC6AA8DEE72D64531D1DC75B082B2633A939D1D6`

## network_connection.yml — UMA Protocol CircleCI Backdoor Collector Connection

**DestinationIp:**
- `45.77.18.181`
- `45.77.68.105`

**DestinationPort:**
- `80`
- `443`
- `8123`
- `8124`
- `8443`
- `53`
- `9444`

## Sources

- https://corgea.com/research/uma-protocol-docker-image-circleci-fork-pr-backdoor-january-2027
