# SophosFirewall.ActiveThreatResponse

`SophosFirewall.ActiveThreatResponse` manages ATP configuration and exceptions, third-party threat feeds, and NDR/MDR settings on a Sophos Firewall.

> **Risk:** The NDR/MDR cmdlets and `Sync-SfosThirdPartyFeed` reach the appliance through an undocumented web admin interface that can change or break on a firmware update without notice.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.ActiveThreatResponse -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosATPSettings   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Read the device-wide ATP configuration | `Get-SfosATPSettings` |
| Change ATP content inspection | `Set-SfosATPSettings -InspectContent all` |
| Exempt a host from ATP inspection | `Add-SfosATPHostException -HostName 'WebServer01'` |
| Remove a host exception | `Remove-SfosATPHostException -HostName 'WebServer01'` |
| Exempt a threat identifier from enforcement | `Add-SfosATPThreatException -Threat 'C2/Generic-A'` |
| Remove a threat exception | `Remove-SfosATPThreatException -Threat 'C2/Generic-A'` |
| List third-party threat feeds | `Get-SfosThirdPartyFeed -NameLike 'Feed'` |
| Disable a third-party threat feed | `Set-SfosThirdPartyFeed -Name 'AbuseChIPFeed' -Enabled 0` |
| Remove a third-party threat feed | `Remove-SfosThirdPartyFeed -Name 'AbuseChIPFeed'` |
| Read NDR intrusion detection settings | `Get-SfosNDRSettings` |
| Change the NDR alert severity | `Set-SfosNDRSettings -Severity critical` |
| Read MDR threat feed settings | `Get-SfosMDRThreatFeed` |
| Change the MDR threat feed action | `Set-SfosMDRThreatFeed -Action logAndDrop` |

### Third-party threat feeds

```powershell
New-SfosThirdPartyFeed -Name 'AbuseChIPFeed' -Action monitor -IndicatorType ip `
    -ExternalURL 'https://feeds.example.com/blocklist.txt' -Authorization noAuthentication `
    -ValidateServerCertificate 1 -PollingInterval 1h -Enabled 1

Sync-SfosThirdPartyFeed -Name 'AbuseChIPFeed'
```

### NDR and MDR

```powershell
Get-SfosNDRSettings
Set-SfosNDRSettings -Severity critical

Get-SfosMDRThreatFeed
Set-SfosMDRThreatFeed -Action logAndDrop
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosATPSettings` | Reads the device-wide ATP configuration. |
| `Set-SfosATPSettings` | Updates the device-wide ATP configuration. |
| `Add-SfosATPHostException` | Adds an IP host exception to ATP inspection. |
| `Remove-SfosATPHostException` | Removes an IP host exception from ATP inspection. |
| `Add-SfosATPThreatException` | Adds a threat identifier exception to ATP enforcement. |
| `Remove-SfosATPThreatException` | Removes a threat identifier exception from ATP enforcement. |
| `Get-SfosThirdPartyFeed` | Retrieves third-party threat feed objects. |
| `New-SfosThirdPartyFeed` | Creates a third-party threat feed object. |
| `Set-SfosThirdPartyFeed` | Updates a third-party threat feed object. |
| `Remove-SfosThirdPartyFeed` | Removes a third-party threat feed object. |
| `Sync-SfosThirdPartyFeed` | Triggers an immediate synchronization of a third-party threat feed. |
| `Get-SfosNDRSettings` | Reads the NDR intrusion detection settings. |
| `Set-SfosNDRSettings` | Updates the NDR intrusion detection settings. |
| `Get-SfosMDRThreatFeed` | Reads the MDR threat feed settings. |
| `Set-SfosMDRThreatFeed` | Updates the MDR threat feed settings. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Add-SfosATPHostException -HostName` | Has to name an existing IP host object; an arbitrary string is rejected. `Add-SfosATPThreatException -Threat` accepts any text. | Create the IP host object first, or use an existing one. |
| `Set-SfosThirdPartyFeed -FeedPassword` / `-ApiKeyValue` | Resending the hash returned by `Get-SfosThirdPartyFeed` clears the whole update instead of keeping the stored secret. | Omit the parameter to leave the stored secret unchanged. |
| `New-SfosThirdPartyFeed -Position` | Can only be set at creation; `Get-SfosThirdPartyFeed` does not return it. | `Set-SfosThirdPartyFeed` has no matching parameter - there is no way to change position after creation. |
| `Set-SfosMDRThreatFeed -Action` | Has no `ValidateSet`; only `logAndDrop` has been observed on a live appliance, and the full range of values is not documented by Sophos. | Pass a value that has not been confirmed at your own risk. |
| `Remove-SfosThirdPartyFeed` | Reports the same status text for a successful delete and for a name that does not exist. | The cmdlet reads the feed list back afterwards and throws only if the object is still present - no extra action needed. |
| `New-SfosThirdPartyFeed -ExternalURL` | Must use the `https://` scheme; the appliance rejects a plain `http://` URL with a `400`. | Use an HTTPS feed URL. |
| `Sync-SfosThirdPartyFeed` | Reaches the appliance through the same undocumented web admin JSON REST interface as the NDR and MDR cmdlets, because the XML API has no operation for this action. | Expect this path to change or break on a firmware update without notice. |

## Requirements

- `SophosFirewall.Core` (installed automatically as a dependency)
- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API
- A firewall account with permission to read and write this area

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [SophosFirewall.Core](../SophosFirewall.Core/README.md)
- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
