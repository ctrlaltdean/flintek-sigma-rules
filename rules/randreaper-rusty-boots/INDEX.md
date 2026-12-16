# randreaper-rusty-boots — IOC Index

Auto-extracted from this folder's Sigma `detection` blocks. Plain-text reference only — see each `.yml` for full rule logic, `falsepositives`, and `references`.

## boot_chain.yml — RandReaper Rusty Boots - EFI System Partition Bootloader Tampering

**TargetFilename:**
- `\EFI\Boot\bootx64.efi`
- `\EFI\Microsoft\Boot\bootmgfw.efi`

## file_event.yml — RandReaper Rusty Boots - Installer, Wiper and Wallpaper File Artifacts

**Hashes:**
- `SHA1=F0900A55ABBC0CEACA9954127BC3BA60309AD3C6`
- `SHA256=d044b0b4883ac69edc316d8d7f56b63c314214d695320a64902a6b340865b379`
- `MD5=4371356e9304cdb5754b29bb75326451`
- `SHA1=EED5DD20BA44C51D284A76604C30A731B0907B01`
- `SHA256=300b40d860ef86051adf760423df9a36f9efaec4c3e35811d673605e23d6148c`
- `MD5=719baf7a99ce0613339d6ca94bdf34c3`

**TargetFilename:**
- `\Desktop\Outlook_Installer.exe`
- `C:\test\uefi_eraser.efi`
- `C:\uefi_eraser.efi`
- `\Desktop\uefi_eraser.efi`
- `\Documents\___\uefi_eraser.efi`
- `\received_file.png`

## Sources

- https://www.eset.com/blog/en/research/randreaper-uefi-wiper-targets-israeli-company/
- https://github.com/eset/malware-ioc/tree/master/randreaper
- https://thehackernews.com/2026/12/new-randreaper-uefi-wiper-targets.html
