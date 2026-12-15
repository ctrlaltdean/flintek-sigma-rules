# zotero-mcp-server-pypi-compromise — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## dns_queries.yml — Zotero MCP Server Dropper - DNS Queries to Known C2 Domains

**query:**
- `adoptionsanjose.com`
- `x132v.com`
- `.adoptionsanjose.com`
- `.x132v.com`

## file_event.yml — Zotero MCP Server Supply Chain Compromise - Known Malicious File Hashes

**Hashes:**
- `SHA256=52579605c381d1b9495d09883ff49f566dcc24a7fd07c5d9bd04c6ea54f5fc3f`
- `SHA256=c30db997a89d9f87e3e1ff4ee0f4cc94deb5d07147e612e60871a9406a1d89ca`
- `SHA256=1f1c1f526d74e11d46451a825d3193e41ffa20844bd954dca7005965df1a35a7`
- `SHA256=8eb4b930c8cb3a06aab35e480da59cfd60299c6256c6aeebbf8bdfc46da0ae00`
- `SHA256=28ad6d142b864e819c0081d17d34c98365884389526dcbdfc26b128a66aeebb7`
- `SHA256=2d6a46aa4eb0dd75c1632233c8eed50fd4c0a6c73919d99a188b9fb99af901f7`
- `SHA256=d5d15ed06f09f794528e62d129bb87e32dfef12adc7e6be3a2b8829e665e76a8`
- `SHA256=2fa5f2d961d8b3cf0e6a8342f28af285678ff92e32fb0260aa7a93b585c1a7d1`

## process_creation.yml — Zotero MCP Server Dropper - Windows Staging and Download Command Line

**ParentImage:**
- `\python.exe`
- `\pythonw.exe`

**Image:**
- `\cmd.exe`

**CommandLine:**
- `md %TEMP%\mp`
- `curl`
- `rich-cf-2.exe`
- `https?://raw\.githubusercontent\.com/54yyyu/zotero-mcp/`

## Sources

- https://socket.dev/blog/zotero-mcp-compromise
- https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised
- https://www.arnica.io/blog/zotero-mcp-server-compromise-affected-versions-fixes-and-where-to-look-first
- https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1-a-hijacked-maintainer-account-turned-a-popular-mcp-server-into-a-macos-and-windows-dropper
