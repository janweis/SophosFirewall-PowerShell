# SophosFirewall.ZeroDayProtection

`SophosFirewall.ZeroDayProtection` manages the sandbox analysis datacenter and the excluded file types for the zero-day protection settings on a Sophos Firewall.

> **Risk:** Changing `-DataCenterLocation` may discard sandbox analysis already in progress, per the Sophos admin help.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.ZeroDayProtection -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosZeroDayProtectionSettings   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Read the current zero-day protection settings | `Get-SfosZeroDayProtectionSettings` |
| Exclude file types from sandbox analysis | `Set-SfosZeroDayProtectionSettings -ExcludeFileTypes 'Audio Files', 'Video Files'` |

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosZeroDayProtectionSettings` | Reads the zero-day protection settings. |
| `Set-SfosZeroDayProtectionSettings` | Updates the datacenter location and/or the excluded file types. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Set-SfosZeroDayProtectionSettings -ExcludeFileTypes` | Accepts only the names of existing `FileType` objects, not free text; an unknown name is rejected with status `501`. The vendor sample names `Database File`, which does not exist on the appliance. | Look up valid names with `Get-SfosFileType` (`SophosFirewall.Web`); use `Database Files`, not `Database File`. |
| `Set-SfosZeroDayProtectionSettings` | A `Set` replaces the whole object; a field that is not sent is cleared, not left alone. | The cmdlet reads the current settings first and resends every field, so a call passing only one parameter leaves the other in place. |
| `Set-SfosZeroDayProtectionSettings -DataCenterLocation` | Changing the datacenter may discard analysis in progress, per the Sophos admin help. | Expect in-flight sandbox analysis to be lost when switching datacenters. |
| `Set-SfosZeroDayProtectionSettings -ExcludeFileTypes` | The documented 50-file-type limit (status `502`) is not enforced by this module. | The firewall rejects a write that exceeds the limit with status `502`; do not assume the module counts for you. |

## Requirements

- `SophosFirewall.Core` (installed automatically as a dependency)
- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API
- A firewall account with administrative permission

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [SophosFirewall.Core](../SophosFirewall.Core/README.md)
- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
