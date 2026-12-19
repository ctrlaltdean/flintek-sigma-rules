# suomirat-kongtuke — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — SUOMIRAT / KongTuke DGA C2 Domain Resolution

**query:**
- `cdnbox7258.com`
- `syncjob4080.com`
- `webupdate6281.net`
- `authmail8781.net`
- `stattoken7426.com`
- `corecrypt2705.net`
- `basebyte4241.com`
- `cdnhash8202.com`
- `globalupdate7834.net`
- `microrun2689.net`
- `glegchner.com`
- `syncservice9638.com`
- `.cdnbox7258.com`
- `.syncjob4080.com`
- `.webupdate6281.net`
- `.authmail8781.net`
- `.stattoken7426.com`
- `.corecrypt2705.net`
- `.basebyte4241.com`
- `.glegchner.com`
- `.syncservice9638.com`

## file_hashes.yml — SUOMIRAT Payload and KongTuke Loader File Hash Match

**Hashes:**
- `2E6D1FBB7B63F4F284931D61A4FE8D7CA796812D14350289E5CAB82E9862B48F`
- `8232E7C54717DD64532A0942A2E16D59C9713BA73AD4028922B039527515D0B1`
- `182464195B349309998C3EB07AE16E5FCAA12867F16089C6D946880C9A3EA87C`
- `ED3C5DE5A9A9A3082B3E66D3138E866D26435B3A9EB518EBC05D4242EA77CFA0`
- `CC35A8C69DEC2140C8DF50C95BA3B0FAA2B83E794846C067265F619966086372`
- `84B732858159DE26BA44B079870CDEA0E90583C0165E85A840108EC8039ED775`
- `101415CCDB892B1D2B567FC719AFC063F7844CA517A919A2452989B74F138B1E`
- `0A24F3799389010FFE3DCCBCA13FA9D4A91C429D1E7DB5F25A9293263D546DC5`
- `AA0507D4629F1D74A13BC9B78D486322B9EDE87C48D925BFF6C4044589E8D43A`
- `0FA6F0913269FA1390EC1EE288D023B336C2D87BA0B1C06CC5806AE39931ED81`
- `8B2658A47E119BE434D91EF43784DE82426265541F871ADF2D28F03A1F3418CE`

## network_connection_fallback_c2.yml — SUOMIRAT-Associated Fallback C2 IP Network Connection

**DestinationIp:**
- `146.70.139.165`
- `62.3.53.87`
- `86.106.87.134`

## Sources

- https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke
- https://thehackernews.com/2026/12/new-rust-based-suomirat-backdoor-with.html
