# devgating — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## file_event.yml — DevGating PyPI Campaign - Persistence Artifacts on Disk

**TargetFilename:**
- `/py_abi2-log.pth`
- `\py_abi2-log.pth`
- `/py_log2/__init__.py`
- `/py_log2/__cached__.py`
- `\py_log2\__init__.py`
- `\py_log2\__cached__.py`
- `/_distutils_hack/__base__.py`
- `\_distutils_hack\__base__.py`
- `/tmp/pylog.txt`
- `/tmp/file.txt`
- `\pylog.txt`
- `/pip3-update.py`

## filehash.yml — DevGating PyPI Campaign - Known Malicious Package File Hashes

**Hashes:**
- `824b3df224c9052ae9c01f4dc6807014eecb37855fc888b16c9098887f962fb0`
- `8b39970f7fc5c58646980092f0114753280ca5ed7df00f3e8d0774f430281631`
- `8960d524263c8ef189fc8070bb684d6673de5d2e07fda19ec054af82f4eeeb1e`
- `8dc7261e57873c03aaaf17c6cd9301ff3b5c00d42b02827241b9bd9a3875c756`
- `a27b99b6c79a087b5cdf89559f84fb53ca02fa25352ed3112e25e4257346f55d`
- `8dc0fb628fe30146413c46cdad56f9233f43236129d4ccc8ba03b1814300d29e`
- `a1a30a419699cbdf2b7009f2d82f9f4552c0a6e0eb0068cca36fbf51d9a101b2`
- `11b4d0b03dba22faddd32c7a4a3e9fd7322661ef1ecb4e1620ba55714f075822`
- `5a529caaf5daa4be09251d66dea82960f7ce1da0d2368c90e47311461032fd92`
- `88c3fe090899c5cd20dff5572b616df30f2749900683801279cf126bd890e123`
- `c7b794f17288e30aeb665530f7f358887a2861889c53f24fa29b7b8e8a69258b`
- `d3927b5df082941274e3774df444ed34e6326045ba18af9ec20127cb8d4932bf`

## network_connection.yml — DevGating PyPI Campaign - C2 HTTP Request to Abused SaaS Endpoints

**c-uri:**
- `https://api.npoint.io/df37d3253fff53e2034f/login`
- `https://frjmzbjbhwvtdnsuodmu.supabase.co/functions/v1/save`
- `https://tzqrmubxuluyccmiialf.supabase.co/functions/v1/register`

## network_connection.yml — DevGating PyPI Campaign - C2 Network Connection to Abused SaaS Subdomains

**DestinationHostname:**
- `frjmzbjbhwvtdnsuodmu.supabase.co`
- `tzqrmubxuluyccmiialf.supabase.co`

## process_creation.yml — DevGating PyPI Campaign - pip Install of Known Malicious Packages

**Image:**
- `\pip.exe`
- `\pip3.exe`
- `\python.exe`
- `\python3.exe`

**CommandLine:**
- `install`
- `mailreader`
- `confext`
- `colook`
- `basic-crypt`
- `basic_crypt`
- `resion`
- `pafex`
- `webreader`
- `pafer`

## Sources

- https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer
- https://corgea.com/research/devgating-mailreader-confext-colook-basic-crypt-pypi-pth-malware-december-2026
