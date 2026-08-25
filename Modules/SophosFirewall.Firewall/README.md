# SophosFirewall.Firewall

`SophosFirewall.Firewall` manages firewall rules, firewall rule groups, NAT rules, and SSL/TLS inspection rules and settings on a Sophos Firewall.

> **Risk:** Changes take effect on live traffic immediately; run `-WhatIf` before any call touching `-Position`, `-After` or `-Before`.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Firewall -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosFirewallRule | Format-Table Name, Status, Position, PolicyType   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Build a network policy object | `$policy = New-SfosFirewallRuleNetworkPolicy -Action Accept -SourceZone 'LAN' -DestinationZone 'WAN'` |
| Preview creating a rule | `New-SfosFirewallRule -Name 'Allow-LAN-to-WAN' -Status Disable -Position Bottom -PolicyType Network -NetworkPolicy $policy -WhatIf` |
| Create a rule | `New-SfosFirewallRule -Name 'Allow-LAN-to-WAN' -Status Disable -Position Bottom -PolicyType Network -NetworkPolicy $policy` |
| Enable an existing rule | `Get-SfosFirewallRule -NameLike 'Allow-LAN-to-WAN' \| Set-SfosFirewallRule -Status Enable` |
| Preview removing a rule | `Remove-SfosFirewallRule -Name 'Allow-LAN-to-WAN' -WhatIf` |
| List NAT rules | `Get-SfosNATRule -NameLike 'SNAT-LAN-to-WAN'` |
| List SSL/TLS inspection rules | `Get-SfosSSLTLSInspectionRule \| Format-Table Name, IsDefault, Enable, DecryptAction` |
| Read device-wide TLS inspection settings | `Get-SfosSSLTLSInspectionSettings` |

### Changing a single field on an existing rule

```powershell
Set-SfosFirewallRule -Name 'Allow-LAN-to-WAN' -ScanVirus Enable
Set-SfosFirewallRule -Name 'Allow-LAN-to-WAN' -LogTraffic Enable -IntrusionPrevention 'lantowan_general'

# start from the current policy instead of New-SfosFirewallRuleNetworkPolicy's own defaults
$policy = (Get-SfosFirewallRule -NameLike 'Allow-LAN-to-WAN').NetworkPolicy |
    New-SfosFirewallRuleNetworkPolicy -ScanVirus Enable
Set-SfosFirewallRule -Name 'Allow-LAN-to-WAN' -NetworkPolicy $policy
```

### Rule groups, NAT rules, SSL/TLS inspection

```powershell
New-SfosFirewallRuleGroup -Name 'Outbound' -Description 'Outbound rules'
Add-SfosFirewallRuleGroupMember -Name 'Outbound' -Members 'Allow-LAN-to-WAN'
Remove-SfosFirewallRuleGroup -Name 'Outbound' -WhatIf

New-SfosNATRule -Name 'SNAT-LAN-to-WAN' -TranslatedSource 'MASQ' -Status Disable -Position Bottom
Get-SfosNATRule -NameLike 'SNAT-LAN-to-WAN' | Set-SfosNATRule -Status Enable
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosFirewallRule` | Retrieves firewall rules. |
| `New-SfosFirewallRule` | Creates a firewall rule. |
| `Set-SfosFirewallRule` | Updates a firewall rule. |
| `Remove-SfosFirewallRule` | Removes a firewall rule. |
| `New-SfosFirewallRuleNetworkPolicy` | Builds a NetworkPolicy object for `New-`/`Set-SfosFirewallRule`. |
| `Get-SfosFirewallRuleGroup` | Retrieves firewall rule groups. |
| `New-SfosFirewallRuleGroup` | Creates a firewall rule group. |
| `Set-SfosFirewallRuleGroup` | Updates a firewall rule group. |
| `Remove-SfosFirewallRuleGroup` | Removes a firewall rule group. |
| `Add-SfosFirewallRuleGroupMember` | Adds rules to a firewall rule group. |
| `Remove-SfosFirewallRuleGroupMember` | Removes rules from a firewall rule group. |
| `Get-SfosNATRule` | Retrieves NAT rules. |
| `New-SfosNATRule` | Creates a NAT rule. |
| `Set-SfosNATRule` | Updates a NAT rule. |
| `Remove-SfosNATRule` | Removes a NAT rule. |
| `Get-SfosSSLTLSInspectionRule` | Retrieves SSL/TLS inspection rules. |
| `New-SfosSSLTLSInspectionRule` | Creates an SSL/TLS inspection rule. |
| `Set-SfosSSLTLSInspectionRule` | Updates an SSL/TLS inspection rule. |
| `Remove-SfosSSLTLSInspectionRule` | Removes an SSL/TLS inspection rule. |
| `Get-SfosSSLTLSInspectionSettings` | Reads the device-wide SSL/TLS inspection settings. |
| `Set-SfosSSLTLSInspectionSettings` | Updates the device-wide SSL/TLS inspection settings. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `New-`/`Set-SfosFirewallRule -PolicyType` | Only `Network` is supported; `User` and `HTTPBased` rules are not built by this module. | Use `PolicyType Network` only. |
| `New-SfosFirewallRule -Position Bottom` | Does not read back as `Bottom` afterwards - reported as `After` the rule that was last in the list at creation time. | Identify the rule by name, not by the `Bottom` value, when checking placement afterwards. |
| `Add-SfosFirewallRuleGroupMember` / rule group member list | Only grows on update; sending a shorter member list does not remove anyone from the group. | Use `Remove-SfosFirewallRuleGroupMember`; it reads the group back and throws if the members it was asked to remove are still present. |
| Firewall rule group deletion | A rule leaves its group automatically when the rule itself is deleted; a group that still has members cannot be deleted. | Remove all members (or delete the member rules) before `Remove-SfosFirewallRuleGroup`. |
| `Set-`/`Remove-SfosSSLTLSInspectionRule` | Refuse to touch a rule with `IsDefault=Yes` - the built-in exemption rule. | Do not target the default rule; there is no undo if it is altered or removed. |
| `Set-SfosNATRule` | `OriginalSourceNetworks`, `OriginalDestinationNetworks`, `OriginalServices`, `NATMethod`, `HealthCheck`, `LoadBalance` and `InterfaceNATPolicyList` are not implemented; an update replaces the whole rule, so running it against a rule that uses any of these fields removes them. | Do not run `Set-SfosNATRule` against a rule using these fields. |
| `Set-SfosSSLTLSInspectionSettings` | Applies device-wide, to every HTTPS connection through the firewall; a wrong value can drop previously allowed traffic or turn off TLS inspection entirely. | Preview with `-WhatIf` first. |
| `New-SfosFirewallRuleNetworkPolicy` | Applies its own defaults to every field not passed - reusing it to change one field on an existing rule wipes the rest of the ~30-field `NetworkPolicy` subtree (`Action`, zone/service lists, `ScanVirus`, `IntrusionPrevention`, `ApplicationControl`, etc.). | Pipe the rule's current `NetworkPolicy` into it, or set the field directly through `Set-SfosFirewallRule`'s own parameter. |

## Requirements

- `SophosFirewall.Core` (installed automatically as a dependency)
- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API
- A firewall account with permission to read and write the rule base

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
