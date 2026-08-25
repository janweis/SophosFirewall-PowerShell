# SophosFirewall.VPN

`SophosFirewall.VPN` manages the VPN area of a Sophos Firewall: IPsec connections, VPN profiles (IKE policies) and failover groups, the Sophos Connect client, SSL VPN (tunnel access settings, policies, bookmarks, bookmark groups, site-to-site connections) and L2TP/PPTP configuration and connections.

> **Risk:** Every write here affects live tunnel traffic immediately; `-Member` on `New-`/`Set-SfosSSLVPNPolicy` also changes the referenced user group's own SSL VPN policy assignment as a side effect.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.VPN -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosIPsecConnection -NameLike 'BranchTunnel'   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Create a site-to-site IPsec connection | `New-SfosIPsecConnection -Name 'BranchTunnel' -ConnectionType SiteToSite -AuthenticationType PresharedKey -PresharedKey $psk -ActionOnVPNRestart Initiate -LocalIDType 'IP Address' -LocalID '198.51.100.1' -RemoteIDType 'IP Address' -RemoteID '198.51.100.2' -LocalSubnet 'BranchLocalNet' -AliasLocalWANPort 'Port2'` |
| List IPsec connections | `Get-SfosIPsecConnection -NameLike 'BranchTunnel'` |
| Activate an IPsec connection | `Set-SfosIPsecConnection -Name 'BranchTunnel' -Status Active` |
| Preview removing an IPsec connection | `Remove-SfosIPsecConnection -Name 'BranchTunnel' -WhatIf` |
| Create an SSL VPN policy | `New-SfosSSLVPNPolicy -Name 'BranchTunnelPolicy' -PolicyType Tunnel -Member 'TestGroup' -PermittedNetworkResourcesIPv4 'BranchLocalNet'` |
| Preview removing an SSL VPN policy | `Remove-SfosSSLVPNPolicy -Name 'BranchTunnelPolicy' -WhatIf` |
| Read the L2TP configuration | `Get-SfosL2TPConfiguration` |
| Grant a user L2TP access | `Add-SfosL2TPConfigurationMember -MemberName 'VPNUser1'` |

### SSL VPN

```powershell
New-SfosSSLVPNPolicy -Name 'BranchTunnelPolicy' -PolicyType Tunnel -Member 'TestGroup' `
    -PermittedNetworkResourcesIPv4 'BranchLocalNet'
Set-SfosSSLVPNPolicy -Name 'BranchTunnelPolicy' -Description 'Updated'
Remove-SfosSSLVPNPolicy -Name 'BranchTunnelPolicy' -WhatIf

$bookmarkPw = ConvertTo-SecureString 'a-strong-password' -AsPlainText -Force
New-SfosSSLBookmark -Name 'IntranetHTTP' -Type HTTP -URL 'intranet.example.com' -BookmarkPort 443 `
    -AutoLogin Enable -LoginUserName 'svc-portal' -SecurePassword $bookmarkPw
```

### L2TP and PPTP

```powershell
Get-SfosL2TPConfiguration
Set-SfosL2TPConfiguration -StartIP '203.0.113.10' -EndIP '203.0.113.20' -PrimaryDNSServer '203.0.113.1'
Add-SfosL2TPConfigurationMember -MemberName 'VPNUser1'
Get-SfosL2TPConnection -NameLike 'Branch'
```

## Cmdlets

### IPsec, VPN profiles, failover groups, Sophos Connect client

| Cmdlet | Purpose |
|---|---|
| `Get-SfosIPsecConnection` | Retrieves IPsec connections. |
| `New-SfosIPsecConnection` | Creates an IPsec connection. |
| `Set-SfosIPsecConnection` | Updates an IPsec connection. |
| `Remove-SfosIPsecConnection` | Removes an IPsec connection. |
| `Get-SfosVPNProfile` | Retrieves VPN profiles (IKE policies). |
| `New-SfosVPNProfile` | Creates a VPN profile. |
| `Set-SfosVPNProfile` | Updates a VPN profile. |
| `Remove-SfosVPNProfile` | Removes a VPN profile. |
| `Get-SfosVPNFailoverGroup` | Retrieves VPN failover groups. |
| `New-SfosVPNFailoverGroup` | Creates a VPN failover group. |
| `Set-SfosVPNFailoverGroup` | Updates a VPN failover group. |
| `Remove-SfosVPNFailoverGroup` | Removes a VPN failover group. |
| `Add-SfosVPNFailoverGroupMember` | Adds an IPsec connection to a failover group. |
| `Remove-SfosVPNFailoverGroupMember` | Removes an IPsec connection from a failover group. |
| `Get-SfosSophosConnectClient` | Reads the Sophos Connect client configuration. |

### SSL VPN: tunnel access, policies, bookmarks, site-to-site

| Cmdlet | Purpose |
|---|---|
| `Get-SfosSSLTunnelAccessSettings` | Reads the device-wide SSL VPN tunnel access settings. |
| `Set-SfosSSLTunnelAccessSettings` | Updates the device-wide SSL VPN tunnel access settings. |
| `Get-SfosSSLVPNPolicy` | Retrieves SSL VPN policies. |
| `New-SfosSSLVPNPolicy` | Creates an SSL VPN policy. |
| `Set-SfosSSLVPNPolicy` | Updates an SSL VPN policy. |
| `Remove-SfosSSLVPNPolicy` | Removes an SSL VPN policy. |
| `Get-SfosSSLBookmark` | Retrieves SSL VPN bookmarks. |
| `New-SfosSSLBookmark` | Creates an SSL VPN bookmark. |
| `Set-SfosSSLBookmark` | Updates an SSL VPN bookmark. |
| `Remove-SfosSSLBookmark` | Removes an SSL VPN bookmark. |
| `Get-SfosSSLBookmarkGroup` | Retrieves SSL VPN bookmark groups. |
| `New-SfosSSLBookmarkGroup` | Creates an SSL VPN bookmark group. |
| `Set-SfosSSLBookmarkGroup` | Updates an SSL VPN bookmark group. |
| `Remove-SfosSSLBookmarkGroup` | Removes an SSL VPN bookmark group. |
| `Add-SfosSSLBookmarkGroupMember` | Adds a bookmark to a bookmark group. |
| `Remove-SfosSSLBookmarkGroupMember` | Removes a bookmark from a bookmark group. |
| `Get-SfosSiteToSiteClient` | Retrieves SSL VPN site-to-site client connections. |
| `New-SfosSiteToSiteClient` | Creates an SSL VPN site-to-site client connection. |
| `Set-SfosSiteToSiteClient` | Updates an SSL VPN site-to-site client connection. |
| `Remove-SfosSiteToSiteClient` | Removes an SSL VPN site-to-site client connection. |
| `Get-SfosSiteToSiteServer` | Retrieves SSL VPN site-to-site server connections. |
| `New-SfosSiteToSiteServer` | Creates an SSL VPN site-to-site server connection. |
| `Set-SfosSiteToSiteServer` | Updates an SSL VPN site-to-site server connection. |
| `Remove-SfosSiteToSiteServer` | Removes an SSL VPN site-to-site server connection. |

### L2TP and PPTP

| Cmdlet | Purpose |
|---|---|
| `Get-SfosL2TPConfiguration` | Reads the L2TP configuration. |
| `Set-SfosL2TPConfiguration` | Updates the L2TP configuration. |
| `Add-SfosL2TPConfigurationMember` | Grants a user L2TP access. |
| `Remove-SfosL2TPConfigurationMember` | Revokes a user's L2TP access. |
| `Get-SfosL2TPConnection` | Retrieves L2TP connections. |
| `New-SfosL2TPConnection` | Creates an L2TP connection. |
| `Set-SfosL2TPConnection` | Updates an L2TP connection. |
| `Remove-SfosL2TPConnection` | Removes an L2TP connection. |
| `Get-SfosPPTPConfiguration` | Reads the PPTP configuration. |
| `Set-SfosPPTPConfiguration` | Updates the PPTP configuration. |
| `Add-SfosPPTPConfigurationMember` | Grants a user PPTP access. |
| `Remove-SfosPPTPConfigurationMember` | Revokes a user's PPTP access. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `New-SfosIPsecConnection` | Requires a name without a hyphen, `-AuthenticationType`, `-ActionOnVPNRestart`, and both `-LocalWANPort` and `-AliasLocalWANPort` set to the WAN interface. The API reference lists the first two as optional; the firewall answers `501` and names both of them whichever one is missing. | Pass both. The cmdlet checks them before the call and names the one you left out. |
| `New-SfosIPsecConnection -Status` | The connection is active as soon as it is created, whatever `-Status` says, and a route-based tunnel gets its XFRM interface at the same moment. | Create the connection only when the tunnel may start negotiating. |
| `New-SfosIPsecConnection -ConnectionType RemoteAccess` | Answers `500 Operation could not be performed on Entity.` with no field named, on every combination tried, while `SiteToSite`, `HostToHost` and `TunnelInterface` succeed in the same session. | Configure remote access IPsec in the web admin; the other three types work through this cmdlet. |
| `Set-SfosIPsecConnection -Status Deactive` | Reports success and leaves a route-based tunnel up. | Remove the connection to stop it. |
| `New-SfosIPsecConnection -PresharedKey` | Not enforced: the create succeeds without a key and stores an empty one on an active connection. | Pass `-PresharedKey` whenever `-AuthenticationType` is `PresharedKey`; check the `PresharedKey` property of `Get-SfosIPsecConnection` if in doubt. |
| `New-SfosVPNFailoverGroup` | Needs `-AutomaticFailback` and at least two `-Connection` members that already exist; any shortfall answers the same `400 failed to bind json`. Only one failover group can exist - a second one is refused with `400` or `409`, whatever it is called. | Create the member connections first, pass two or more of them plus `-AutomaticFailback`, and keep to a single group. |
| `Remove-SfosVPNFailoverGroup` | The member IPsec connections stay; only the group and its failover monitoring go. | Remove the members separately if they are no longer wanted. |
| `New-SfosL2TPConnection` | Needs `-Policy` and both `-LocalWANPort` and `-AliasLocalWANPort` on the same interface, none of which the API reference marks mandatory. A missing `-Policy` answers `500`, a missing `-LocalWANPort` answers `545`, and neither response names a field. | Pass `-Policy`; `-LocalWANPort` defaults to `-AliasLocalWANPort`. |
| `New-`/`Set-SfosL2TPConnection -LocalID` / `-RemoteID` | Stored only when `-LocalIDType` / `-RemoteIDType` is passed (or already on record) as well; without the type the firewall discards the ID and still answers `200`/`201`. Both cmdlets now throw client-side before calling the firewall in that case. | Pass the matching type with every ID. A connection created before this check existed can still carry an ID with no type on record; `Set-` only throws if you touch that ID. |
| `Get-SfosL2TPConnection -NameLike` | The entity accepts no server-side filter, so the cmdlet reads every connection and matches the name on the client. | Nothing to do; expect the full list on the wire. |
| `Set-SfosL2TPConnection -PresharedKey` | Never read back, so it is not part of the read-modify-write. Any call against a PresharedKey connection re-sends and overwrites the key on the firewall, even when the change requested is unrelated (for example only `-Description`). | Pass the current key on every call to a PresharedKey connection, not just when changing it. |
| `-ServerConfigurationFile` (`New-`/`Set-SfosSiteToSiteClient`) | Uploaded as a multipart file; the local `.apc`/`.epc` path must exist when the cmdlet runs. The upload mechanism is confirmed against a live firewall, but the success path with a genuine exported file has not been verified. | Keep the source file local and reachable; treat the result as unconfirmed until checked independently. |
| `SiteToSiteServer` / `L2TPConnection` names | Must not contain a hyphen. | Use hyphen-free names. |
| `Set-SfosL2TPConfiguration` / `Set-SfosPPTPConfiguration` | Require `-StartIP`, `-EndIP` and `-PrimaryDNSServer` on every update; once a value is written it cannot be cleared back to empty through the API. | Treat the first write to either singleton as permanent. |
| `Remove-SfosSSLVPNPolicy` | Fails while a user group still references the policy. | Remove or rewire the referencing group first. |
| `-Member` (`New-`/`Set-SfosSSLVPNPolicy`) | Sets the referenced group's own SSL VPN policy assignment as a side effect (see Risk above). | Use a dedicated test group while trying out a call. |
| `Remove-SfosSSLBookmark` | Does not delete the object on this firmware even though the request succeeds. | The cmdlet reads the bookmark back afterwards and throws instead of reporting a false success; remove via the web admin. |
| `Get-SfosSSLBookmark` / `Set-SfosSSLBookmark` password | `Get-SfosSSLBookmark` never returns the stored password in plain text. | Pass `-SecurePassword` explicitly on `Set-SfosSSLBookmark` when the password needs to be certain rather than relying on it being preserved. |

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
