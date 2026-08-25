# Sophos Firewall PowerShell Module Suite

Twenty-one PowerShell modules for managing Sophos XGS/SFOS firewalls through their XML management API - 745 cmdlets across twenty-one areas of the appliance configuration.

> **Risk:** Some cmdlets change settings the management session itself depends on - appliance access, admin authentication, interfaces and zones, spoof prevention, HA. Every write cmdlet supports `-WhatIf`; each module's README names the ones that can end the session.

## Install from the PowerShell Gallery

Every module is published on the [PowerShell Gallery](https://www.powershellgallery.com/packages/SophosFirewall.Core). Install only the area you need - `SophosFirewall.Core` comes with it as a dependency.

**Latest release on the Gallery: 1.4.0**, all twenty modules. The suite is released as a whole, so every published module carries the same version and no module has to be paired with a different vintage of `SophosFirewall.Core`. The module table below gives the version each module currently carries in this repository - modules changed since the last release already show the next number.

```powershell
Install-Module SophosFirewall.HostsAndServices -Repository PSGallery -Scope CurrentUser   # one area

Find-Module SophosFirewall.* -Repository PSGallery | Install-Module -Scope CurrentUser     # all twenty
Update-Module SophosFirewall.*                                                             # later, to upgrade

Get-InstalledModule SophosFirewall.* | Format-Table Name, Version                          # what is installed here
Find-Module SophosFirewall.* -Repository PSGallery | Format-Table Name, Version            # what the Gallery has
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosIPHost   # read-only
```

Fails? -> [Setup and troubleshooting](Modules/SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Which module do I need?

| Task | Module |
|---|---|
| Open a port for a new server | [HostsAndServices](Modules/SophosFirewall.HostsAndServices/README.md) for the host and service objects, [Firewall](Modules/SophosFirewall.Firewall/README.md) for the rule |
| Add a VLAN, an interface, a zone, DNS or DHCP | [Network](Modules/SophosFirewall.Network/README.md) |
| Add a static route, an SD-WAN policy or a gateway | [Routing](Modules/SophosFirewall.Routing/README.md) |
| Connect a site or a remote user | [VPN](Modules/SophosFirewall.VPN/README.md) |
| Publish an internal web application (WAF) | [WebServer](Modules/SophosFirewall.WebServer/README.md) |
| Block a URL, a category or a file type | [Web](Modules/SophosFirewall.Web/README.md) |
| Restrict an application | [Applications](Modules/SophosFirewall.Applications/README.md) |
| Add users, or wire up AD/LDAP/RADIUS | [Authentication](Modules/SophosFirewall.Authentication/README.md) |
| Tune IPS, DoS protection or spoof prevention | [IntrusionPrevention](Modules/SophosFirewall.IntrusionPrevention/README.md) |
| Read logs, run a console command, check appliance health | [Diagnostics](Modules/SophosFirewall.Diagnostics/README.md) |
| Set up SNMP, notifications, system time, API access | [Administration](Modules/SophosFirewall.Administration/README.md) |
| Set up syslog, QoS, High Availability or RED | [SystemServices](Modules/SophosFirewall.SystemServices/README.md) |
| Scan mail, configure anti-spam or SPX | [Email](Modules/SophosFirewall.Email/README.md) |
| Manage certificates, CAs and revocation lists | [Certificates](Modules/SophosFirewall.Certificates/README.md) |
| Define schedules, admin roles or decryption profiles | [Profiles](Modules/SophosFirewall.Profiles/README.md) |
| Add threat feeds or ATP exceptions | [ActiveThreatResponse](Modules/SophosFirewall.ActiveThreatResponse/README.md) |
| Configure sandbox analysis | [ZeroDayProtection](Modules/SophosFirewall.ZeroDayProtection/README.md) |
| Switch Sophos Central management or Security Heartbeat | [SophosCentral](Modules/SophosFirewall.SophosCentral/README.md) |
| Send a request no cmdlet covers yet | [Core](Modules/SophosFirewall.Core/README.md) |

## Finding your way

```powershell
Get-Command -Module SophosFirewall.*          # every cmdlet currently loaded
Get-Help New-SfosIPHost -Examples             # runnable examples for one cmdlet
Get-SfosSession                               # registered connections, IsDefault marks the ambient one
New-SfosIPHost -Name 'Server1' -HostType IP -IPAddress '192.0.2.50' -WhatIf   # preview any write
```

## Working with more than one firewall

`Connect-SfosFirewall -Name` registers a connection without making it the default. Every cmdlet in every module accepts `-Session`.

```powershell
$fw1 = Connect-SfosFirewall -Firewall '192.0.2.10' -Credential $cred1 -Name fw1
$fw2 = Connect-SfosFirewall -Firewall '192.0.2.20' -Credential $cred2 -Name fw2 -NoDefault

Get-SfosIPHost -Session $fw1 -NameLike 'Server1' | ForEach-Object {
    New-SfosIPHost -Name $_.Name -HostType $_.HostType -IPAddress $_.IPAddress -Session $fw2
}

Disconnect-SfosFirewall -All
```

## Modules

Grouped the way the web admin menu and the API reference group them.

### MONITOR & ANALYZE

| Module | Version | Cmdlets | Purpose |
|---|---|---|---|
| [SophosFirewall.Diagnostics](Modules/SophosFirewall.Diagnostics/README.md) | 1.4.1 | 14 | Support access, log records, device console commands, health check, dashboard data |
| [SophosFirewall.ZeroDayProtection](Modules/SophosFirewall.ZeroDayProtection/README.md) | 1.4.0 | 2 | Sandbox analysis datacenter and excluded file types |

### PROTECT

| Module | Version | Cmdlets | Purpose |
|---|---|---|---|
| [SophosFirewall.Email](Modules/SophosFirewall.Email/README.md) | 1.4.1 | 70 | SMTP and POP/IMAP scanning policies, MTA address groups and exceptions, data control, SPX, anti-spam, mail configuration |
| [SophosFirewall.Web](Modules/SophosFirewall.Web/README.md) | 1.4.2 | 55 | URL groups, web categories, file types, user activities, filter policies and exceptions, surfing quotas |
| [SophosFirewall.IntrusionPrevention](Modules/SophosFirewall.IntrusionPrevention/README.md) | 1.4.1 | 32 | IPS policies and rules, custom signatures, DoS settings, spoof prevention, trusted MACs |
| [SophosFirewall.Firewall](Modules/SophosFirewall.Firewall/README.md) | 1.4.2 | 23 | Firewall rules and rule groups, NAT rules, SSL/TLS inspection |
| [SophosFirewall.Applications](Modules/SophosFirewall.Applications/README.md) | 1.4.1 | 22 | Application filter policies and rules, application objects, categories, classification |
| [SophosFirewall.WebServer](Modules/SophosFirewall.WebServer/README.md) | 1.4.0 | 18 | Web server publishing (WAF), protection policies, authentication policies and templates, slow HTTP protection |
| [SophosFirewall.Wireless](Modules/SophosFirewall.Wireless/README.md) | 1.4.1 | 32 | Wireless networks and their enable switch, access point groups, hotspots, vouchers, walled garden, login page certificate |
| [SophosFirewall.ActiveThreatResponse](Modules/SophosFirewall.ActiveThreatResponse/README.md) | 1.4.1 | 15 | ATP configuration and exceptions, third-party threat feeds, NDR and MDR settings |

### CONFIGURE

| Module | Version | Cmdlets | Purpose |
|---|---|---|---|
| [SophosFirewall.Network](Modules/SophosFirewall.Network/README.md) | 1.4.3 | 104 | Interfaces, VLANs, link aggregation, bridges, zones, gateways, DNS, DHCP, ARP, tunnels |
| [SophosFirewall.Authentication](Modules/SophosFirewall.Authentication/README.md) | 1.4.2 | 99 | Authentication servers, users and groups, guest/clientless users, OTP, admin/VPN/web authentication, captive portal, SSO, STAS, live users |
| [SophosFirewall.VPN](Modules/SophosFirewall.VPN/README.md) | 1.4.2 | 51 | IPsec connections and profiles, Sophos Connect, SSL VPN, L2TP, PPTP, failover groups |
| [SophosFirewall.Routing](Modules/SophosFirewall.Routing/README.md) | 1.4.2 | 34 | Gateways and health checks, SD-WAN, static and multicast routes, PIM |
| [SophosFirewall.SystemServices](Modules/SophosFirewall.SystemServices/README.md) | 1.4.2 | 22 | QoS policies, syslog servers, the system service daemon manager, High Availability, RED |

### SYSTEM

| Module | Version | Cmdlets | Purpose |
|---|---|---|---|
| [SophosFirewall.HostsAndServices](Modules/SophosFirewall.HostsAndServices/README.md) | 1.4.1 | 57 | IP/FQDN/MAC hosts, country groups, services and their groups |
| [SophosFirewall.Administration](Modules/SophosFirewall.Administration/README.md) | 1.4.3 | 44 | Notification, SNMP, appliance access, admin and web admin settings, administrator and user password complexity, time, messages, Netflow, local service ACL, XML API access, restart/shutdown/factory reset |
| [SophosFirewall.Profiles](Modules/SophosFirewall.Profiles/README.md) | 1.4.0 | 20 | Schedules, access time policies, data transfer policies, decryption profiles, administration profiles |
| [SophosFirewall.Certificates](Modules/SophosFirewall.Certificates/README.md) | 1.4.0 | 11 | Certificates, certificate authorities, revocation lists |
| [SophosFirewall.SophosCentral](Modules/SophosFirewall.SophosCentral/README.md) | 1.4.1 | 4 | Sophos Central switches (reporting, management, configuration backup), Security Heartbeat, Synchronized Application Control |

### Transport

| Module | Version | Cmdlets | Purpose |
|---|---|---|---|
| [SophosFirewall.Core](Modules/SophosFirewall.Core/README.md) | 1.4.3 | 16 | Connection management, API transport, XML escaping, web admin and CLI console access |

Two areas of the API navigation have no module yet: PROTECT > Wireless and SYSTEM > Backup & Firmware.

## Requirements

- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API (default port 4444)
- A firewall account with API access
- XML API access enabled on the appliance (SYSTEM > Administration > API access)

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)
- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)