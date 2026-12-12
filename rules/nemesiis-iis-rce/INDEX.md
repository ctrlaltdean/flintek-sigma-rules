# nemesiis-iis-rce — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — NemesIIS Mass Exploitation - Known Payload File Hashes

**Hashes:**
- `1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0`
- `1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96`
- `3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb`
- `904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9`
- `90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64`
- `92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd`
- `99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820`
- `9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28`
- `9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b`
- `a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0`
- `f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41`
- `848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259`
- `64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb`
- `9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8`
- `a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01`
- `0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3`
- `30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2`
- `29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa`
- `5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257`

## network_connection.yml — NemesIIS Mass Exploitation - Confirmed C2/Malware Infrastructure

**DestinationIp:**
- `104.243.43.115`

**DestinationHostname:**
- `888317.xyz`
- `td-pool-01.f1push-eino.workers.dev`
- `gulf.moneroocean.stream`
- `kaquanhao.oss-cn-hongkong.aliyuncs.com`
- `c05.45-39-198-18.sslip.io`

## network_connection_delivery.yml — NemesIIS Mass Exploitation - Payload Delivery/Dropper Hosts

**DestinationIp:**
- `149.104.111.71`
- `179.43.175.22`
- `45.248.9.172`
- `45.86.68.64`
- `132.243.175.158`
- `38.102.85.181`
- `45.39.198.18`
- `129.226.91.205`
- `38.33.137.165`
- `134.255.225.217`
- `38.242.137.130`
- `180.71.194.241`
- `59.96.60.100`

**DestinationHostname:**
- `179.43.175.22.nip.io`
- `.179.43.175.22.nip.io`

## webserver.yml — NemesIIS Exploitation - IIS Request/Webshell Pattern

**cs-uri-query:**
- `/:",1)`
- `Shared Sub New`
- `HttpContext.Current.Response`

**cs-uri-stem:**
- `aspnet_webadmin_b03f5f7f11d50a3a`
- `/w[0-9a-f]{8}\.aspx$`

## network_connection_artex_panel.yml — NemesIIS - Confirmed ARTEX Panel and FleetAgent C2 Network Connection

**DestinationIp:**
- `179.43.140.215` (ARTEX panel, self-signed cert CN=artex-panel, issued 2026-12-02)
- `179.43.175.22` (FleetAgent C2; also listed as a dropper host above)
- `103.96.1.40` (exploit source, same wave)

## file_event_fleetagent.yml — NemesIIS - FleetAgent V8 RAT and PowerShell Stager File Hashes

**Hashes:**
- `958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e` (FleetAgent V8 RAT, winsvc.exe)
- `49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377` (stage-1 PowerShell stager)

## Sources

- https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
- https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis-iocs.csv
- https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity
