# unc6671-browser-implant — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns.yml — UNC6671 Browser Implant - Malicious DNS Query

**query:**
- `oskeysetup.com`
- `itkeyenroll.com`
- `.oskeysetup.com`
- `.itkeyenroll.com`

## filehash.yml — UNC6671 Browser Implant - Known Malicious File Hash

**Hashes:**
- `930898e8b65e9cf4e2595ac4092042a707cca8922751e723ad8b86260655154a`
- `ea8d30c42e758559e78bd1fe97f8849011beb7f24c7f092a066a5a62fa7fbe6f`
- `f5d0ce71d92f44162cf033c1778016167dd6e71990037ad7248037f179a79958`
- `8718fac3772af7c3d288b0c2ee4f520e89bdfa42c2050bb5adffb02a336d0d90`
- `6d41217e0accda48cedf88f5e43dc096a928f308f7134b53e0c879b449bad419`
- `d31ebf24dc07757fc6737acc7a03f250d522e6d1acea4078325bc278ef07806b`
- `544df06ec79533206db4f319d877dd84e40d7228f65088452623fa8447906a82`
- `4a50bfb9a78e1de77c5563360fdb5df1c7318c8d8e92b7a6f0761e2eba064082`
- `b43c7b0dacd8152a03b672b9f2af7f4dceca73a114f1298c1cec3a95c764e333`
- `8de98726280e7b5877759b9b80ad40e45d887ce77689d996489ef70e24c14c4a`

## network_connection.yml — UNC6671 Browser Implant - C2 Network Connection

**DestinationIp:**
- `31.42.184.213`

## Sources

- https://deoxy.net/blog/inside-unc6671s-browser-implant/
