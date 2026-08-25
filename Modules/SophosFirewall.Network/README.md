# SophosFirewall.Network

`SophosFirewall.Network` manages the Network area of a Sophos Firewall: interfaces, VLANs, link aggregation groups, bridge pairs and aliases, zones, the gateway configuration, DNS, DHCP, static ARP and router advertisements, and tunnels.

> **Risk:** A wrong IP address, a zone on the wrong interface, or a gateway change can sever the path back to the management interface and make the appliance unreachable; run `-WhatIf` before any call touching `Interface`, `Zone` or `GatewayConfiguration`.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Network -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosInterface | Format-Table Name, Hardware, NetworkZone, InterfaceStatus   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| List interfaces | `Get-SfosInterface \| Format-Table Name, Hardware, NetworkZone, InterfaceStatus` |
| Preview an MTU change | `Set-SfosInterface -Hardware 'Port1' -MTU 9000 -WhatIf` |
| Find disconnected links | `Get-SfosInterfaceStatus \| Where-Object { -not $_.Connected }` |
| Preview creating a VLAN | `New-SfosVLAN -Name 'DMZ-VLAN' -Interface 'Port1' -VLANID 100 -Zone 'DMZ' -IPv4Assignment Static -IPAddress '198.51.100.1' -Netmask '255.255.255.0' -WhatIf` |
| Update a VLAN's zone | `Set-SfosVLAN -Interface 'Port1' -VLANID 100 -Zone 'DMZ'` |
| Preview removing a VLAN | `Remove-SfosVLAN -Interface 'Port1' -VLANID 100 -WhatIf` |
| Preview creating a zone | `New-SfosZone -Name 'Extranet' -Type DMZ -Description 'Partner extranet' -WhatIf` |
| Read a zone's appliance access | `(Get-SfosZone -NameLike 'LAN').ApplianceAccess` |

### VLANs and zones

```powershell
New-SfosVLAN -Name 'DMZ-VLAN' -Interface 'Port1' -VLANID 100 -Zone 'DMZ' -IPv4Assignment Static -IPAddress '198.51.100.1' -Netmask '255.255.255.0' -WhatIf
Set-SfosVLAN -Interface 'Port1' -VLANID 100 -Zone 'DMZ'
Remove-SfosVLAN -Interface 'Port1' -VLANID 100 -WhatIf

New-SfosZone -Name 'Extranet' -Type DMZ -Description 'Partner extranet' -WhatIf
(Get-SfosZone -NameLike 'LAN').ApplianceAccess
```

### DNS host entries and request routes

```powershell
$address = New-SfosDNSHostEntryAddress -EntryType Manual -IPFamily IPv4 -IPAddress '198.51.100.10'
New-SfosDNSHostEntry -HostName 'server.example.com' -Address $address -WhatIf

New-SfosDNSRequestRoute -DomainName 'internal.example.com' -TargetServer 'Internal-DNS-Server' -WhatIf
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosInterface` | Retrieves interface objects. |
| `Set-SfosInterface` | Updates a physical interface. |
| `Get-SfosInterfaceStatus` | Reads the live link status of every interface (connected, speed, duplex, MAC address, MTU) from the web admin console's dashboard. |
| `New-SfosInterfaceIPv4Configuration` | Builds an IPv4 configuration for `Set-SfosInterface`. |
| `New-SfosInterfaceIPv6Configuration` | Builds an IPv6 configuration for `Set-SfosInterface`. |
| `New-SfosInterfaceMSSConfiguration` | Builds an MSS configuration for `Set-SfosInterface`. |
| `Get-SfosVLAN` | Retrieves VLAN objects. |
| `New-SfosVLAN` | Creates a VLAN sub-interface. |
| `Set-SfosVLAN` | Updates a VLAN. |
| `Remove-SfosVLAN` | Removes a VLAN. |
| `Get-SfosLAG` | Retrieves link aggregation group objects. |
| `New-SfosLAG` | Creates a link aggregation group. |
| `Set-SfosLAG` | Updates a link aggregation group. |
| `Remove-SfosLAG` | Removes a link aggregation group. |
| `New-SfosLAGMSSConfiguration` | Builds an MSS configuration for LAG cmdlets. |
| `Get-SfosBridgePair` | Retrieves bridge pair objects. |
| `New-SfosBridgePair` | Creates a bridge pair. |
| `Set-SfosBridgePair` | Updates a bridge pair. |
| `Remove-SfosBridgePair` | Removes a bridge pair. |
| `New-SfosBridgePairMSSConfiguration` | Builds an MSS configuration for bridge pair cmdlets. |
| `Get-SfosAlias` | Retrieves interface alias objects. |
| `New-SfosAlias` | Creates an interface alias. |
| `Set-SfosAlias` | Updates an interface alias. |
| `Remove-SfosAlias` | Removes an interface alias. |
| `Get-SfosCellularWAN` | Reads the cellular WAN modem state. |
| `Set-SfosCellularWAN` | Updates the cellular WAN modem state. |
| `Get-SfosIPTunnel` | Retrieves IP tunnel objects. |
| `New-SfosIPTunnel` | Creates an IP tunnel. |
| `Set-SfosIPTunnel` | Updates an IP tunnel. |
| `Remove-SfosIPTunnel` | Removes an IP tunnel. |
| `Get-SfosGreTunnel` | Retrieves GRE tunnel objects. |
| `New-SfosGreTunnel` | Creates a GRE tunnel. |
| `Set-SfosGreTunnel` | Updates a GRE tunnel. |
| `Remove-SfosGreTunnel` | Removes a GRE tunnel. |
| `Get-SfosGreRoute` | Retrieves GRE route objects. |
| `New-SfosGreRoute` | Creates a GRE route. |
| `Set-SfosGreRoute` | Updates a GRE route. |
| `Remove-SfosGreRoute` | Removes a GRE route. |
| `Get-SfosTAP` | Retrieves TAP interface objects. |
| `New-SfosTAP` | Configures a TAP interface. |
| `Set-SfosTAP` | Updates a TAP interface. |
| `Remove-SfosTAP` | Removes a TAP interface configuration. |
| `Get-SfosREDDevice` | Retrieves RED device objects. |
| `New-SfosREDDevice` | Creates a RED device. |
| `Set-SfosREDDevice` | Updates a RED device. |
| `Remove-SfosREDDevice` | Removes a RED device. |
| `Get-SfosWiFi6Interface` | Retrieves WiFi 6 interface objects. |
| `New-SfosWiFi6Interface` | Creates a WiFi 6 interface. |
| `Set-SfosWiFi6Interface` | Updates a WiFi 6 interface. |
| `Remove-SfosWiFi6Interface` | Removes a WiFi 6 interface. |
| `Get-SfosZone` | Retrieves zone objects. |
| `New-SfosZone` | Creates a zone. |
| `Set-SfosZone` | Updates a zone. |
| `Remove-SfosZone` | Removes a zone. |
| `Get-SfosGatewayConfiguration` | Reads the device-wide gateway configuration. |
| `Set-SfosGatewayConfiguration` | Updates the device-wide gateway configuration. |
| `New-SfosGatewayConfigurationGateway` | Builds a gateway entry for `Set-SfosGatewayConfiguration`. |
| `Get-SfosARPConfiguration` | Reads the ARP cache configuration. |
| `Set-SfosARPConfiguration` | Updates the ARP cache configuration. |
| `Get-SfosStaticARP` | Retrieves static ARP entries. |
| `New-SfosStaticARP` | Creates a static ARP entry. |
| `Set-SfosStaticARP` | Updates a static ARP entry. |
| `Remove-SfosStaticARP` | Removes a static ARP entry. |
| `Clear-SfosARPCache` | Flushes the dynamic ARP cache entries. |
| `Get-SfosRouterAdvertisement` | Retrieves router advertisement configurations. |
| `New-SfosRouterAdvertisement` | Creates a router advertisement configuration. |
| `Set-SfosRouterAdvertisement` | Updates a router advertisement configuration. |
| `Remove-SfosRouterAdvertisement` | Removes a router advertisement configuration. |
| `Get-SfosDNS` | Reads the DNS resolver settings. |
| `Set-SfosDNS` | Updates the DNS resolver settings. |
| `New-SfosDNSIPv4Settings` | Builds the IPv4 settings object for `Set-SfosDNS`. |
| `New-SfosDNSIPv6Settings` | Builds the IPv6 settings object for `Set-SfosDNS`. |
| `Get-SfosDNSHostEntry` | Retrieves DNS host entries. |
| `New-SfosDNSHostEntry` | Creates a DNS host entry. |
| `Set-SfosDNSHostEntry` | Updates a DNS host entry. |
| `Remove-SfosDNSHostEntry` | Removes a DNS host entry. |
| `New-SfosDNSHostEntryAddress` | Builds an address entry for DNS host entry cmdlets. |
| `Add-SfosDNSHostEntryMember` | Adds an address to a DNS host entry. |
| `Remove-SfosDNSHostEntryMember` | Removes an address from a DNS host entry. |
| `Get-SfosDNSRequestRoute` | Retrieves DNS request routes. |
| `New-SfosDNSRequestRoute` | Creates a DNS request route. |
| `Set-SfosDNSRequestRoute` | Updates a DNS request route. |
| `Remove-SfosDNSRequestRoute` | Removes a DNS request route. |
| `Add-SfosDNSRequestRouteMember` | Adds a target server to a DNS request route. |
| `Remove-SfosDNSRequestRouteMember` | Removes a target server from a DNS request route. |
| `Get-SfosDynamicDNS` | Retrieves dynamic DNS configurations. |
| `New-SfosDynamicDNS` | Creates a dynamic DNS configuration. |
| `Set-SfosDynamicDNS` | Updates a dynamic DNS configuration. |
| `Remove-SfosDynamicDNS` | Removes a dynamic DNS configuration. |
| `Get-SfosDHCPServer` | Retrieves DHCP server objects. |
| `New-SfosDHCPServer` | Creates a DHCP server. |
| `Set-SfosDHCPServer` | Updates a DHCP server. |
| `Remove-SfosDHCPServer` | Removes a DHCP server. |
| `Set-SfosDHCPServerStatus` | Switches an existing DHCP server on or off. |
| `Enable-SfosDHCPServer` | Switches an existing DHCP server on. |
| `Disable-SfosDHCPServer` | Switches an existing DHCP server off. |
| `Get-SfosDHCPServerIpv6` | Retrieves IPv6 DHCP server objects. |
| `New-SfosDHCPServerIpv6` | Creates an IPv6 DHCP server. |
| `Set-SfosDHCPServerIpv6` | Updates an IPv6 DHCP server. |
| `Remove-SfosDHCPServerIpv6` | Removes an IPv6 DHCP server. |
| `Get-SfosDHCPRelay` | Retrieves DHCP relay objects. |
| `New-SfosDHCPRelay` | Creates a DHCP relay. |
| `Set-SfosDHCPRelay` | Updates a DHCP relay. |
| `Remove-SfosDHCPRelay` | Removes a DHCP relay. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Get-`/`Set-SfosInterface` | Physical ports cannot be created or removed through this API. | Only read and update existing interfaces; there is no `New-` or `Remove-` for `Interface`. |
| `Get-SfosInterfaceStatus` | Not part of the XML API - reads the undocumented web admin console dashboard; read-only, and can change or break with a firmware update. Its `Hardware` values do not all have a `Get-SfosInterface` counterpart. | Treat as best-effort troubleshooting data, not configuration state. |
| `Remove-SfosVLAN` by `Name` | Removing by `Name` alone deletes nothing; a VLAN is identified by the firewall-computed `Hardware` value. | Let the cmdlet resolve `Interface`/`VLANID` to `Hardware` itself; it also confirms the object is gone afterwards. |
| `New-SfosAlias` | An interface alias has no caller-supplied name - the firewall derives it as `Interface:Index`; there is no `-Name` parameter. | Use `Get-SfosAlias` to find the generated name before a later `Set-`/`Remove-` call. |
| `New-SfosDNSRequestRoute -TargetServer` | Must name an existing IP host object of type `IP`, not a raw IP address. | Create the IP host object first. |
| `New-SfosTAP -Hardware` | An unrecognised value creates nothing and reports no error. | Check with `Get-SfosTAP` afterwards. |
| `Set-SfosStaticARP` | No in-place update exists; the cmdlet removes and recreates the entry. | Expect a brief gap in which the mapping does not exist. |
| `New-`/`Remove-SfosIPTunnel` | `New-SfosIPTunnel` requires `-Hardware`; `Remove-SfosIPTunnel` needs both `Name` and `Hardware`. | Omit `-Hardware` on removal and let the cmdlet resolve it through `Get-SfosIPTunnel`. |
| `Set-SfosBridgePair` | Its MSS override parameter is `-Override`, not `-OverrideMSS` as on `Interface`, `VLAN` and `LAG`. | Use `-Override` for `BridgePair`. |
| `GatewayConfiguration` | Singleton with only `Get-`/`Set-` cmdlets. | Do not look for a `New-` or `Remove-` for `GatewayConfiguration`. |
| `Get-SfosZone -TypeLike` | The firewall's own filter on `Type` returns no matches at all, not the full set. | This cmdlet filters client-side instead. |
| `New-`/`Set-SfosGreRoute` | The parameter is `-HostAddress` (alias `-Host`), not `-Host`. | `$Host` is an automatic PowerShell variable; use `-HostAddress` or the alias. |
| `Remove-SfosGreTunnel` | Not documented as a delete operation for this entity in the vendor API. | Verify the result with `Get-SfosGreTunnel` after removal. |

## Requirements

- `SophosFirewall.Core` (installed automatically as a dependency)
- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API
- A firewall account with permission to read and write this area

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [SophosFirewall.HostsAndServices](../SophosFirewall.HostsAndServices/README.md)
- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
