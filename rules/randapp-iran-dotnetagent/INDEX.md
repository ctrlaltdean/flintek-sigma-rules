# randapp-iran-dotnetagent — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — RandApp Lookalike C2 Domain DNS Resolution (Atlantic Council / CBS News Lures)

**query:**
- `atlanticcouncil.co`
- `atlanticcouncil.live`
- `cbsnews.date`
- `.atlanticcouncil.co`
- `.atlanticcouncil.live`
- `.cbsnews.date`

## file_hashes.yml — RandApp / DotNetAgent Payload File Hash Match

**Hashes:**
- `AFA276E9E3539BF0BA3F946B837FFF9013911693B70BE4DA7118B92F08C7E357`
- `49AE6615E50973EA7775182AA821FA662CF60DE79EEBB18C6555D93B90040180`
- `A10F2262F00DBABD45EF9C0646537175515B4A11ABD6BCB919BCA59D1C2BCD3E`

## Sources

- https://www.iru.com/blog/randapp-iranian-espionage-campaign
- https://thehackernews.com/2026/12/suspected-iranian-hackers-use-fake.html
- https://gbhackers.com/fake-cbs-news
- https://cybersecuritynews.com/fake-atlantic-council-meetings
