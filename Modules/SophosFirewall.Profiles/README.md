# SophosFirewall.Profiles

`SophosFirewall.Profiles` manages schedules, access time policies, data transfer policies, decryption profiles and administration profiles on a Sophos Firewall.

> **Risk:** An administration profile is a role, not a per-account setting; it affects every administrator account it is currently assigned to.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Profiles -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosSchedule   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Create a schedule | `New-SfosSchedule -Name 'Night shift' -Type Recurring -Days 'Week Days' -StartTime '22:00' -StopTime '06:00'` |
| Create an access time policy | `New-SfosAccessTimePolicy -Name 'Night access' -Strategy Allow -Schedule 'Night shift'` |
| List access time policies with a given strategy | `Get-SfosAccessTimePolicy -StrategyLike Allow` |
| Create a data transfer policy | `New-SfosDataTransferPolicy -Name '10 GB Monthly' -RestrictionBasedOn TotalDataTransfer -CycleType Cyclic -CyclePeriod Month -CycleDataTransferInMB 10240` |
| Create a decryption profile | `New-SfosDecryptionProfile -Name 'Standard TLS' -MinTLSVersion 'TLS v1.2'` |
| Create an administration profile | `New-SfosAdministrationProfile -Name 'Report Viewer' -Dashboard Read-Write` |

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosSchedule` | Reads schedule objects. |
| `New-SfosSchedule` | Creates a schedule object. |
| `Set-SfosSchedule` | Updates a schedule object. |
| `Remove-SfosSchedule` | Removes a schedule object. |
| `Get-SfosAccessTimePolicy` | Reads access time policies. |
| `New-SfosAccessTimePolicy` | Creates an access time policy. |
| `Set-SfosAccessTimePolicy` | Updates an access time policy. |
| `Remove-SfosAccessTimePolicy` | Removes an access time policy. |
| `Get-SfosDataTransferPolicy` | Reads data transfer policies. |
| `New-SfosDataTransferPolicy` | Creates a data transfer policy. |
| `Set-SfosDataTransferPolicy` | Updates a data transfer policy. |
| `Remove-SfosDataTransferPolicy` | Removes a data transfer policy. |
| `Get-SfosDecryptionProfile` | Reads decryption profiles. |
| `New-SfosDecryptionProfile` | Creates a decryption profile. |
| `Set-SfosDecryptionProfile` | Updates a decryption profile. |
| `Remove-SfosDecryptionProfile` | Removes a decryption profile. |
| `Get-SfosAdministrationProfile` | Reads administration profiles (roles). |
| `New-SfosAdministrationProfile` | Creates an administration profile. |
| `Set-SfosAdministrationProfile` | Updates an administration profile. |
| `Remove-SfosAdministrationProfile` | Removes an administration profile. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Get-SfosSchedule` / schedule "All the time" | The predefined access time policies reference this schedule, but `Get-SfosSchedule` cannot retrieve it - a `\<Get\>` on it answers `No. of records Zero.` | Schedule names are not validated client-side against existing schedule objects; a value that only exists as a built-in reference is still accepted. |
| `New-SfosDecryptionProfile -IsDefault` | The cmdlet never sends `IsDefault`; the firewall sets it to `no` on its own. | Do not look for an `-IsDefault` parameter - there is none. |
| `New-`/`Set-SfosDecryptionProfile -MinTLSVersion` / `-MaxTLSVersion` | The firewall rejects a lone bound with an uninformative `501`; the two values must travel together. | Set only one; the cmdlet fills in the other automatically before sending the request. |
| `Set-`/`Remove-SfosAdministrationProfile` | An administration profile is a role, not a per-account setting. | Check every administrator account currently assigned to the profile before changing or removing it. |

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
