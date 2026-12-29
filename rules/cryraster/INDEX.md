# cryraster — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — CryRaster CryBound RAT - Malicious Domain DNS Query

**query:**
- `breakingxz.lat`
- `artxz.lat`
- `.breakingxz.lat`
- `.artxz.lat`

## file_event.yml — CryRaster CryBound RAT - Known Payload File Hash Match

**Hashes:**
- `1ec69ff66addfeea9f59e602e8bd16c90175505996e52e7feebbef9239c5bf82`
- `8c98e2473b551bd169d9348818c84375415d0373352b7baf549e31fe7201abd8`
- `2d453e6bb605a42dd8e96265b57b20033a08f623ae81a0c1ccab0dd973e91b2f`
- `5713f05de876d75384eb51c41dfbecaa65725582d89d96e8b878ecb5f8194227`
- `f796f77d41fe7c2f07e6fcc1ffedd492870733c803ece66b16dfb59bc8113de6`
- `08028c9f9b93be24124569b325d4c63aa22f49b0e1fd4eecbdab57c012874d66`
- `9ad082d9e788f6d7870c72f45e64b789a0e44423927ee6a7a04838bc06fec13d`
- `89c82948859923d17747ff8f6104dfb6add4596995ff6882d403d46f6a7648c9`
- `260d30a876963024d3a0a481b354ca6d9dac002515dbefed5087160111d39153`
- `b281406876c7d90d97b6ee19ba812d7a7a6f184207ff50b26ee8ca0e5173c4c1`
- `27c9fbf820ef5ce042eea3d5a06c7ec63b3a92b93b4762a71f84f599788680a2`
- `2d0f3b843af70d8a8e9a52bd6fbc98c25d7a4130702d04974ea85fc501c98dcb`

## network_connection.yml — CryRaster CryBound RAT - C2 Network Connection by Hostname

**DestinationHostname:**
- `breakingxz.lat`
- `artxz.lat`
- `.breakingxz.lat`
- `.artxz.lat`

## proxy_requests.yml — CryRaster CryBound RAT - C2 HTTP Request Markers

**c-uri-hostname:**
- `breakingxz.lat`
- `artxz.lat`
- `.breakingxz.lat`
- `.artxz.lat`

## Sources

- https://safedep.io/blog/raster-svg-npm-svg-dropper
- https://safedep.io/ti/campaigns/cryraster
