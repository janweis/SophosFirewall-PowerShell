# SophosFirewall.Routing

`SophosFirewall.Routing` manages gateway objects, health check profiles, SD-WAN profiles and policy routes, static (unicast) routes, and multicast/PIM routing on a Sophos Firewall.

> **Risk:** A wrong route or a removed gateway can cut off the appliance's own management path along with the API used to repair it; run `-WhatIf` before any unfamiliar call against a production firewall.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Routing -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosGatewayHost | Format-Table Name, GatewayIP, Interface   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Create a gateway object | `New-SfosGatewayHost -Name 'ISP1' -IPFamily IPv4 -GatewayIP '192.0.2.1' -Interface 'Port1'` |
| Update a gateway object | `Set-SfosGatewayHost -Name 'ISP1' -MailNotification ON` |
| Preview removing a gateway object | `Remove-SfosGatewayHost -Name 'ISP1' -WhatIf` |
| Create an SD-WAN profile | `New-SfosSDWANProfile -Name 'Branch-Profile' -GatewayName 'ISP1' -EnableSLA OFF -HealthCheckProfileName 'Default-Health-Check'` |
| Read live SD-WAN performance figures | `Get-SfosSDWANPerformance \| Format-Table ProfileName, GatewayName, Connections, DataTransferBytes` |
| Check for routes referencing a profile before removing it | `Get-SfosSDWANPolicyRoute \| Where-Object { $_.SDWANProfileName -eq 'Branch-Profile' }` |
| List static routes | `Get-SfosUnicastRoute \| Format-Table DestinationIP, Netmask, Gateway, Status` |

### SD-WAN and static routes

```powershell
New-SfosSDWANProfile -Name 'Branch-Profile' -GatewayName 'ISP1' -EnableSLA OFF -HealthCheckProfileName 'Default-Health-Check'
New-SfosSDWANPolicyRoute -Name 'Branch-Route' -DestinationNetwork 'Branch-Net' -LinkSelection SelectSDWANProfile -SDWANProfileName 'Branch-Profile'

# Live connection counts, data volume and load-balancing weight per profile and gateway
Get-SfosSDWANPerformance | Format-Table ProfileName, GatewayName, Connections, DataTransferBytes

# Check for dependent routes before removing a profile
Get-SfosSDWANPolicyRoute | Where-Object { $_.SDWANProfileName -eq 'Branch-Profile' }
Remove-SfosSDWANPolicyRoute -Name 'Branch-Route'
Remove-SfosSDWANProfile -Name 'Branch-Profile'

New-SfosUnicastRoute -DestinationIP '203.0.113.0' -Netmask '255.255.255.0' -Interface 'Port1' -Status OFF -Description 'Test route'
Get-SfosUnicastRoute | Format-Table DestinationIP, Netmask, Gateway, Status
Remove-SfosUnicastRoute -DestinationIP '203.0.113.0' -Netmask '255.255.255.0'
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosGatewayHost` | Retrieves gateway objects. |
| `New-SfosGatewayHost` | Creates a gateway object. |
| `Set-SfosGatewayHost` | Updates a gateway object. |
| `Remove-SfosGatewayHost` | Removes a gateway object. |
| `Get-SfosHealthCheckProfile` | Retrieves health check profiles. |
| `New-SfosHealthCheckProfile` | Creates a health check profile. |
| `Set-SfosHealthCheckProfile` | Updates a health check profile. |
| `Remove-SfosHealthCheckProfile` | Removes a health check profile. |
| `Get-SfosHealthCheckProfileStatus` | Reads the on/off state of a health check. |
| `Set-SfosHealthCheckProfileStatus` | Switches a health check on or off, by its internal record name. |
| `Enable-SfosGatewayHealthCheck` | Switches a gateway's health check on, by the gateway name. |
| `Disable-SfosGatewayHealthCheck` | Switches a gateway's health check off, by the gateway name. |
| `Enable-SfosSDWANProfileHealthCheck` | Switches an SD-WAN profile's health check on, by the profile name. |
| `Disable-SfosSDWANProfileHealthCheck` | Switches an SD-WAN profile's health check off, by the profile name. |
| `Get-SfosSDWANProfile` | Retrieves SD-WAN profiles. |
| `New-SfosSDWANProfile` | Creates an SD-WAN profile. |
| `Set-SfosSDWANProfile` | Updates an SD-WAN profile. |
| `Remove-SfosSDWANProfile` | Removes an SD-WAN profile. |
| `Get-SfosSDWANPerformance` | Reads the live connection count, data volume and load-balancing weight measured per SD-WAN profile and gateway. |
| `Get-SfosSDWANPolicyRoute` | Retrieves SD-WAN policy routes. |
| `New-SfosSDWANPolicyRoute` | Creates an SD-WAN policy route. |
| `Set-SfosSDWANPolicyRoute` | Updates an SD-WAN policy route. |
| `Remove-SfosSDWANPolicyRoute` | Removes an SD-WAN policy route. |
| `Get-SfosSDWANPolicyRouteStatus` | Reads the enable/disable status of an SD-WAN policy route. |
| `Set-SfosSDWANPolicyRouteStatus` | Enables or disables an SD-WAN policy route. |
| `Get-SfosUnicastRoute` | Retrieves static routes. |
| `New-SfosUnicastRoute` | Creates a static route. |
| `Set-SfosUnicastRoute` | Updates a static route. |
| `Remove-SfosUnicastRoute` | Removes a static route. |
| `Get-SfosMulticastRoute` | Retrieves multicast routes. |
| `New-SfosMulticastRoute` | Creates a multicast route. |
| `Set-SfosMulticastRoute` | Updates a multicast route. |
| `Remove-SfosMulticastRoute` | Removes a multicast route. |
| `Get-SfosMulticastConfiguration` | Reads the device-wide multicast forwarding setting. |
| `Get-SfosPIMDynamicRouting` | Reads the device-wide PIM dynamic routing configuration. |
| `Set-SfosPIMDynamicRouting` | Updates the device-wide PIM dynamic routing configuration. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Get-SfosHealthCheckProfile` | A standalone health check profile does not appear until it is attached to a gateway or an SD-WAN profile. | Use `Get-SfosHealthCheckProfileStatus` to confirm it exists in the meantime. |
| `Set-SfosUnicastRoute` | Removes and recreates the route instead of updating it in place, because an in-place update is refused by this firmware; there is a brief window where the route does not exist. The firewall also accepts duplicate routes with the same destination and mask. | `New-SfosUnicastRoute` checks for an existing route with the same destination and netmask first and refuses it client-side. |
| `Remove-SfosSDWANProfile` | Removing a profile that a policy route still references deletes the referencing route as well, without a separate confirmation. | Check `Get-SfosSDWANPolicyRoute \| Where-Object { $_.SDWANProfileName -eq $Name }` before removing a profile that may still be in use. |
| `Set-SfosHealthCheckProfileStatus` / `Set-SfosSDWANPolicyRouteStatus` | The firewall answers success for a name that does not exist. | Both cmdlets read the object back after the call and throw if the name was not found or the status was not applied. |
| `New-`/`Set-`/`Remove-SfosMulticastRoute`, `Get-SfosMulticastConfiguration`, `Set-SfosPIMDynamicRouting` | Creating or updating a multicast route is not confirmed to succeed on this firmware. `Get-SfosMulticastConfiguration` has no matching `Set-*` cmdlet - it is read-only. `Set-SfosPIMDynamicRouting` applies to the whole device and was verified only at the level of the generated request, not against a live change. | Treat multicast route writes and `Set-SfosPIMDynamicRouting` as unverified against a live device change. |
| `Get-SfosSDWANPerformance` | Does not use the XML API: it signs in to the firewall's web admin console the way a browser does, an undocumented path that can change or break on a firmware update without notice. Profile and gateway names come from the same web admin screen, not from `Get-SfosSDWANProfile`. | An id the appliance reports without a matching name yields `$null` for that name rather than a guess; do not treat the result as coming from the documented API. |
| `Enable-`/`Disable-SfosSDWANProfileHealthCheck` | The health check record an SD-WAN profile uses is named by its own `HealthCheckProfileName` field, not by the SD-WAN profile's name with any fixed prefix - a profile named `Branch-Profile` can reference a record named anything. More than one SD-WAN profile can reference the same record, so switching it through one profile's name also switches it for every other profile that shares it. | The cmdlets resolve the name for you and write a warning naming every other profile affected before switching; read the warning before confirming on a shared record. |
| Enabled/disabled state (`HealthCheckProfile.Status`, `HealthCheckProfileStatus.Status`, `UnicastRoute.Status`, `SDWANPolicyRoute.Status`) | Represented differently across entities: `HealthCheckProfile.Status` is `1`/`0`, `HealthCheckProfileStatus.Status` and `UnicastRoute.Status` are `ON`/`OFF`, `SDWANPolicyRoute.Status` is `1`/`0` text. | Pass the value through exactly as the firewall uses it for that entity; one entity's spelling does not apply to another. |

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
