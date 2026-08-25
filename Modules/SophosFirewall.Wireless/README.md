# SophosFirewall.Wireless

`SophosFirewall.Wireless` manages wireless networks, their enable/disable switch, access point groups, hotspots, voucher definitions and the hotspot advanced configuration on a Sophos Firewall.

> **Risk:** Changing or removing a wireless network takes its SSID off the air and disconnects every client on it; a network in `SeparateZone` mode carries an interface that firewall rules may reference.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Wireless -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosWirelessNetwork | Format-Table Name, SSID, SecurityMode, ClientTraffic, Status   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| See which SSIDs are on the air | `Get-SfosWirelessNetworkStatus \| Format-Table Name, HardwareName, Status` |
| Publish a bridged staff network | `New-SfosWirelessNetwork -Name 'Staff' -HardwareName 'wlstaff' -SSID 'Staff' -SecurityMode WPA2Personal -Key 'ChooseAStrongPassphrase' -ClientTraffic BridgetoAPLAN -FrequencyBand 2.4and5GHz` |
| Publish a guest network on a zone of its own | `New-SfosWirelessNetwork -Name 'Guest' -HardwareName 'wlguest' -SSID 'Guest' -SecurityMode NoEncryption -ClientTraffic SeparateZone -Zone 'WiFi' -IPAddress '10.20.30.1' -Netmask '255.255.255.0' -FrequencyBand 2.4GHz -ClientIsolation Enabled` |
| Change one field on a network | `Set-SfosWirelessNetwork -Name 'Guest' -ClientIsolation Enabled` |
| Take a network off the air | `Set-SfosWirelessNetworkStatus -Name 'Guest' -Status Disable` |
| Preview removing a network | `Remove-SfosWirelessNetwork -Name 'Guest' -WhatIf` |
| Let a group of access points publish a network | `Add-SfosWirelessGroupingMember -Name 'DefaultGroup' -Network 'Guest'` |
| Define a voucher | `New-SfosVoucherDefinition -Name '1 Day, 2 GB' -ValidityPeriod 1 -ValidityUnit Days -DataVolume 2 -DataUnit GB` |
| Reach a host before the hotspot login | `Add-SfosWalledGardenMember -AllowedNetwork 'Update-Server'` |
| Inventory the radio hardware | `Get-SfosWirelessLocalAP; Get-SfosWirelessAccessPoint` |

### Guest Wi-Fi behind a terms-of-use hotspot

```powershell
New-SfosWirelessNetwork -Name 'Guest' -HardwareName 'wlguest' -SSID 'Guest' -SecurityMode NoEncryption `
    -ClientTraffic SeparateZone -Zone 'WiFi' -IPAddress '10.20.30.1' -Netmask '255.255.255.0' -FrequencyBand 2.4GHz

New-SfosHotspot -Name 'GuestPortal' -Interface 'Guest' -HotspotType TermsOfUseAcceptance `
    -SessionExpiry After24hours -TermsOfUse 'Guest network. Use is logged.'

Add-SfosWirelessGroupingMember -Name 'DefaultGroup' -Network 'Guest'
Get-SfosWirelessNetworkStatus -NameLike 'Guest'   # confirm it is on the air
```

### Hotspot advanced configuration

```powershell
Get-SfosGeneralVoucherOptions
Set-SfosGeneralVoucherOptions -DeleteOption Enable -DeleteExpiredVouchersAfter 30
Set-SfosLoginPageCertificate -Certificate 'ApplianceCertificate'

Set-SfosWalledGarden -AllowedNetwork @('Update-Server', 'Payment-Gateway')   # replaces the whole list
Remove-SfosWalledGardenMember -AllowedNetwork 'Payment-Gateway'
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosWirelessNetwork` | Retrieves wireless networks. |
| `New-SfosWirelessNetwork` | Creates a wireless network. |
| `Set-SfosWirelessNetwork` | Updates a wireless network. |
| `Remove-SfosWirelessNetwork` | Removes a wireless network. |
| `Get-SfosWirelessNetworkStatus` | Reads the enabled state of the wireless networks. |
| `Set-SfosWirelessNetworkStatus` | Switches a wireless network on or off. |
| `Get-SfosWirelessGrouping` | Retrieves access point groups. |
| `New-SfosWirelessGrouping` | Creates an access point group. |
| `Set-SfosWirelessGrouping` | Updates an access point group. |
| `Remove-SfosWirelessGrouping` | Removes an access point group. |
| `Add-SfosWirelessGroupingMember` | Adds wireless networks to an access point group. |
| `Remove-SfosWirelessGroupingMember` | Removes wireless networks from an access point group. |
| `Get-SfosHotspot` | Retrieves hotspots. |
| `New-SfosHotspot` | Creates a hotspot. |
| `Set-SfosHotspot` | Updates a hotspot. |
| `Remove-SfosHotspot` | Removes a hotspot. |
| `Get-SfosVoucherDefinition` | Retrieves voucher definitions. |
| `New-SfosVoucherDefinition` | Creates a voucher definition. |
| `Set-SfosVoucherDefinition` | Updates a voucher definition. |
| `Remove-SfosVoucherDefinition` | Removes a voucher definition. |
| `Get-SfosGeneralVoucherOptions` | Reads the general voucher options. |
| `Set-SfosGeneralVoucherOptions` | Updates the general voucher options. |
| `Get-SfosLoginPageCertificate` | Reads the certificate of the hotspot login page. |
| `Set-SfosLoginPageCertificate` | Sets the certificate of the hotspot login page. |
| `Get-SfosWalledGarden` | Reads the hotspot walled garden. |
| `Set-SfosWalledGarden` | Replaces the hotspot walled garden. |
| `Add-SfosWalledGardenMember` | Adds hosts or networks to the hotspot walled garden. |
| `Remove-SfosWalledGardenMember` | Removes hosts or networks from the hotspot walled garden. |
| `Get-SfosWirelessAccessPoint` | Retrieves the registered access points. |
| `Get-SfosWirelessMeshNetwork` | Retrieves the mesh networks. |
| `Get-SfosWirelessLocalAP` | Reads the radio configuration of the built-in access point. |
| `Get-SfosWirelessProtectionGlobalSettings` | Reads the device-wide wireless protection settings. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| Every reference to a wireless network | The firewall stores the network's **hardware name**, not its name: in `WirelessNetworkStatus`, in a group's member list and in a hotspot's interface list. Sent with the name, the first answers `526`, the other two `501`. | Pass the network name; every cmdlet here translates in both directions. It costs one extra read per call. |
| `New-SfosWirelessNetwork` | The enabled state cannot be set at creation - a new network is always on the air, whatever was sent. | Follow the create with `Set-SfosWirelessNetworkStatus -Status Disable`. |
| `New-SfosWirelessNetwork -HardwareName` | Cannot be changed afterwards, and it is what a delete request addresses. | Choose it deliberately; `Set-SfosWirelessNetwork` writes it back unchanged. |
| `Remove-SfosWirelessNetwork` | A delete addressed by the network name answers `<Status code="">` and removes nothing. | Nothing - the cmdlet resolves the hardware name itself. |
| `Set-SfosWirelessNetwork` and time-based access | The schedule of a network with `TimeBasedAccess Enabled` is accepted on a write but never returned on a read, so an update cannot preserve it. | Re-assign the schedule in the web console after an update, or leave such networks alone. |
| `Set-SfosWirelessNetwork -SecurityMode` / `-Encryption` | Every mode except `NoEncryption` and `WEPOpen` needs an encryption algorithm, and personal and WEP modes need a key, even though both are documented as optional. | Pass `-Encryption` and `-Key` in the same call that switches the mode. |
| `New-SfosHotspot -Interface` | An interface carries at most one hotspot; a second one is refused with `541`. | Give each hotspot its own interface. |
| Hotspot login page customization | The uploaded page assets cannot be read back, so no cmdlet here switches customization on and every write selects the standard login page. | Customize the login page in the web console; do not run `Set-SfosHotspot` against a hotspot whose page you customized there. |
| `New-`/`Set-SfosHotspot -HostnameType` | The value for "no host name" is the literal string `None (IP Address)`, spaces and parentheses included. | Use the value as spelled; the parameter validates it. |
| `Set-SfosVoucherDefinition` | A partial update replaces the whole definition; a `TimeQuota` or `DataVolume` of `0` means "no limit" on a read but is refused with `501` on a write. | Nothing - the cmdlet reads first and omits the zero fields. Use `-ClearTimeQuota` / `-ClearDataVolume` to drop a limit. |
| `Set-SfosGeneralVoucherOptions -DeleteExpiredVouchersAfter` | Same zero rule: `0` reads back as "never delete" and cannot be written. | Leave the field out to keep "never delete"; the range starts at 1 day. |
| `Get-SfosWalledGarden` | The block is missing from the response entirely while the list is empty. | Read the empty result as empty; `AllowedNetworkList` is `@()`, not an error. |
| `Set-SfosWalledGarden` | Replaces the whole list, including with an empty one. | Use `Add-`/`Remove-SfosWalledGardenMember` to change a single entry. |
| Advanced configuration writes | Each of the three blocks reports its status under its own element, and a write to one leaves the other two untouched. | Nothing - each cmdlet evaluates its own block. |
| `WirelessLocalAP` and `WirelessProtectionGlobalSettings` | Read-only here. There is no write path for the radio configuration of the built-in access point, and none for the global settings: their documented zone list is never returned on a read, so a full-replace write would clear it with no way back. | Change both in the web console. |
| `Get-SfosWirelessAccessPoint`, `Get-SfosWirelessMeshNetwork` | Return an empty list on an appliance with no access point registered, and their property mapping follows the vendor sample rather than a measured response. | Compare against `-AsXml` when a field looks wrong. |

## Requirements

- `SophosFirewall.Core` 1.4.3 or later (installed automatically as a dependency)
- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API
- A firewall account with permission to read and write the wireless configuration

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
