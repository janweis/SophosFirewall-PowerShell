# SophosFirewall.SystemServices

`SophosFirewall.SystemServices` manages QoS (traffic shaping) policies, syslog servers, the daemon-managed system services, High Availability configuration, and RED (Remote Ethernet Device) broker configuration on a Sophos Firewall.

> **Risk:** `Initialize-SfosHAConfiguration` forms an HA cluster immediately - the appliance reboots and pairs with its peer as part of the call.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.SystemServices -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosSystemServiceStatus -NameLike 'DHCP'   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Create a QoS policy | `New-SfosQoSPolicy -Name 'Branch Office Cap' -PolicyBasedOn User -ImplementationOn Total -PolicyType Strict -Priority Normal3 -TotalBandwidth 512` |
| List QoS policies | `Get-SfosQoSPolicy -NameLike 'Branch Office Cap'` |
| Update a QoS policy | `Set-SfosQoSPolicy -Name 'Branch Office Cap' -ImplementationOn Total -PolicyType Strict -TotalBandwidth 1024` |
| Remove a QoS policy | `Remove-SfosQoSPolicy -Name 'Branch Office Cap'` |
| Create a syslog server | `New-SfosSyslogServer -Name 'Branch Syslog' -ServerAddress 'syslog.example.com' -SyslogPort 514 -EnableSecureConnection Disable -SeverityLevel Information` |
| Restart a system service | `Set-SfosSystemService -Name AntiVirus -Action Restart` |
| Read HA configuration | `Get-SfosHAConfiguration` |
| Read RED broker configuration | `Get-SfosREDConfiguration` |
| Read RED beta firmware setting | `Get-SfosREDBetaFirmware` |

### Syslog servers and the daemon manager

```powershell
New-SfosSyslogServer -Name 'Branch Syslog' -ServerAddress 'syslog.example.com' `
    -SyslogPort 514 -EnableSecureConnection Disable -SeverityLevel Information
Set-SfosSyslogServer -Name 'Branch Syslog' -SeverityLevel Debug
Remove-SfosSyslogServer -Name 'Branch Syslog'

Get-SfosSystemServiceStatus -NameLike 'DHCP'
Set-SfosSystemService -Name AntiVirus -Action Restart
```

### High Availability and RED

```powershell
Get-SfosHAConfiguration

$pw = Read-Host -AsSecureString
Initialize-SfosHAConfiguration -Quick -Device Auxilliary -NodeName node2 -DedicatedLink Port4 -Passphrase $pw -WhatIf

Get-SfosREDConfiguration
Set-SfosREDConfiguration -Status Disable -WhatIf
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosQoSPolicy` | Retrieves QoS (traffic shaping) policies. |
| `New-SfosQoSPolicy` | Creates a QoS policy. |
| `Set-SfosQoSPolicy` | Updates a QoS policy. |
| `Remove-SfosQoSPolicy` | Removes a QoS policy. |
| `Get-SfosSyslogServer` | Retrieves syslog server objects. |
| `New-SfosSyslogServer` | Creates a syslog server object. |
| `Set-SfosSyslogServer` | Updates a syslog server object. |
| `Remove-SfosSyslogServer` | Removes a syslog server object. |
| `Get-SfosSystemServiceStatus` | Reads the status of the daemon-managed system services. |
| `Set-SfosSystemService` | Starts, stops or restarts a daemon-managed system service. |
| `Get-SfosHAConfiguration` | Reads the High Availability configuration. |
| `Initialize-SfosHAConfiguration` | Configures and forms an HA cluster. |
| `Reset-SfosHAConfiguration` | Resets the interactive HA configuration to unconfigured. |
| `Disable-SfosHAConfiguration` | Disables High Availability. |
| `Get-SfosREDConfiguration` | Reads the RED broker configuration. |
| `Set-SfosREDConfiguration` | Updates the RED broker configuration. |
| `Get-SfosREDTLSVersionSettings` | Reads the TLS version used for RED broker connections. |
| `Set-SfosREDTLSVersionSettings` | Sets the TLS version used for RED broker connections. |
| `Get-SfosREDDeviceDeauthorizationSettings` | Reads the automatic RED device deauthorization settings. |
| `Set-SfosREDDeviceDeauthorizationSettings` | Updates the automatic RED device deauthorization settings. |
| `Get-SfosREDBetaFirmware` | Reads the RED beta firmware setting. |
| `Set-SfosREDBetaFirmware` | Enables or disables RED beta firmware. |
| `Enable-SfosREDBetaFirmware` | Switches the RED beta firmware track on. |
| `Disable-SfosREDBetaFirmware` | Switches the RED beta firmware track off. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `New-`/`Set-SfosQoSPolicy -BandwidthUsageType` | Only `Individual` or `Shared` are valid; any other value can blank both `BandwidthUsageType` and `PolicyBasedOn` on the stored object. `PolicyBasedOn Firewall` is stored and read back as `FirewallRule`. | Pass only `Individual` or `Shared`, and expect `FirewallRule` back when reading a policy created with `-PolicyBasedOn Firewall`. |
| `Get-SfosSyslogServer -NameLike` | Filters client-side; sending a server-side filter to this entity returns one fixed record instead of the matching set. `Facility` must be upper-case (for example `LOCAL3`). Creating a syslog server without `-LogSettings` leaves every log category disabled. | Rely on the client-side filter, set `Facility` in upper-case, and pass `-LogSettings` explicitly when categories must be enabled. |
| `Set-SfosSystemService -Action` | Only supports `Start`, `Stop` and `Restart`; there is no `Disable` action. | Do not expect a `Disable` action. |
| `Get-SfosHAConfiguration` | Returns nothing on an appliance with no HA peer configured. | Treat an empty result as "not configured", not as a failed request. |
| `Get-SfosREDConfiguration -Status` | Describes whether the RED feature itself is enabled. | Do not read it as an indicator of whether the API call succeeded. |

## Requirements

- `SophosFirewall.Core` (installed automatically as a dependency)
- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API
- A firewall account with permission to read and write this area

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [SophosFirewall.Core](../SophosFirewall.Core/README.md)
- [HA setup](HA-Setup.md)
- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
