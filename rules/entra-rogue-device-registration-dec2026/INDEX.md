# entra-rogue-device-registration-dec2026 — IOC Index

No discrete IOCs (domains/IPs/hashes) in this incident's rules. Detection
relies on a correlated **field pattern**, not an indicator list:

- `DeviceDetail.operatingSystem` build string `10.0.19041.928` (ROADtools'
  default build string) — benign in isolation, must be correlated with
  registration volume/anomaly (see `device_build_string.yml`)
- Device naming pattern matching ROADtools' default rogue-device naming
  convention (see `device_registration_pattern.yml`)

See the `.yml` files for the full field/filter logic and sources.
