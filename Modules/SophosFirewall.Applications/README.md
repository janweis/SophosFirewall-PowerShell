# SophosFirewall.Applications

`SophosFirewall.Applications` manages the Application Control area of a Sophos Firewall: application filter policies and their rules, application objects, the 26 application filter categories with their QoS assignment, application classification assignments, and the device-wide application classification switch.

> **Risk:** An application filter policy applies to live traffic the moment it is assigned to a rule.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Applications -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosApplicationFilterPolicy | Format-Table Name, DefaultAction, Description   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Build a policy rule object | `$rule = New-SfosApplicationFilterPolicyRule -SelectAllRule Disable -Application 'Lantern' -Action Deny -Schedule 'All The Time'` |
| Create an application filter policy | `New-SfosApplicationFilterPolicy -Name 'BranchOfficeBlockLantern' -DefaultAction Allow -Rule $rule` |
| List filter policies matching a name | `Get-SfosApplicationFilterPolicy -NameLike 'BranchOffice'` |
| Update a policy's description | `Set-SfosApplicationFilterPolicy -Name 'BranchOfficeBlockLantern' -Description 'Blocks a single application'` |
| Remove a policy | `Remove-SfosApplicationFilterPolicy -Name 'BranchOfficeBlockLantern'` |
| Read a single application's classification | `Get-SfosApplicationClassificationAssignment -ApplicationLike '1Password'` |
| Update a single application's classification | `Set-SfosApplicationClassificationAssignment -Application '1Password' -Classification 'New'` |

### Application objects and categories

```powershell
New-SfosApplicationObject -Name 'KnownProxyApp' -SelectAllRule Disable -Application 'Lantern'
Set-SfosApplicationObject -Name 'KnownProxyApp' -Application 'Lantern', 'TurboVPN'
Remove-SfosApplicationObject -Name 'KnownProxyApp'

Get-SfosApplicationFilterCategory -NameLike 'Mobile'
Add-SfosApplicationFilterCategoryMember -Name 'Mobile Applications' -Application 'Instagram' -QoSPolicy 'Streaming Video - Limit to SD Quality'
Remove-SfosApplicationFilterCategoryMember -Name 'Mobile Applications' -Application 'Instagram'
```

### Classification assignments

```powershell
Get-SfosApplicationClassificationAssignment -ApplicationLike '1Password'
Set-SfosApplicationClassificationAssignment -Application '1Password' -Classification 'New'

@(
    [PSCustomObject]@{ Application = '10Web'; Classification = 'New' }
    [PSCustomObject]@{ Application = '1Password'; Classification = 'New' }
) | Set-SfosApplicationClassificationAssignmentBatch
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosApplicationFilterPolicy` | Retrieves application filter policies. |
| `New-SfosApplicationFilterPolicy` | Creates an application filter policy. |
| `Set-SfosApplicationFilterPolicy` | Updates an application filter policy. |
| `Remove-SfosApplicationFilterPolicy` | Removes an application filter policy. |
| `New-SfosApplicationFilterPolicyRule` | Builds a rule for a policy's rule list. |
| `Add-SfosApplicationFilterPolicyRule` | Appends a rule to an existing policy's rule list. |
| `Remove-SfosApplicationFilterPolicyRule` | Removes a rule from a policy's rule list by index. |
| `Get-SfosApplicationObject` | Retrieves application objects. |
| `New-SfosApplicationObject` | Creates an application object. |
| `Set-SfosApplicationObject` | Updates an application object. |
| `Remove-SfosApplicationObject` | Removes an application object. |
| `Get-SfosApplicationFilterCategory` | Retrieves application filter categories. |
| `Set-SfosApplicationFilterCategory` | Updates an application filter category. |
| `Add-SfosApplicationFilterCategoryMember` | Adds or updates a per-application QoS override in a category. |
| `Remove-SfosApplicationFilterCategoryMember` | Removes a per-application QoS override from a category. |
| `Get-SfosApplicationClassificationAssignment` | Retrieves application classification assignments. |
| `Set-SfosApplicationClassificationAssignment` | Updates one application's classification. |
| `Set-SfosApplicationClassificationAssignmentBatch` | Updates several applications' classifications in one request. |
| `Get-SfosApplicationClassification` | Reads the device-wide application classification switch. |
| `Set-SfosApplicationClassification` | Switches device-wide application classification on or off. |
| `Enable-SfosApplicationClassification` | Switches device-wide application classification on. |
| `Disable-SfosApplicationClassification` | Switches device-wide application classification off. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `-CategoryList`/`-RiskList`/`-CharacteristicsList`/`-TechnologyList` on a policy rule or application object | Not settable directly; with `-SelectAllRule Disable` they are computed from `-Application`, and with `-SelectAllRule Enable` the reverse happens - `-Application` itself is computed, discarding whichever side you did not choose. | Pick one selection side per object and accept that the other is server-computed. |
| `-SelectAllRule Disable` without `-Application` | Would delete the rule or object instead of creating it. | The cmdlets refuse this combination before sending it; always pass `-Application` together with `Disable`. |
| `-SmartFilter` | A third selection mode; always reads back as `-SelectAllRule Enable`. | Expect `Enable` in the read-back regardless of which mode created the object. |
| `New-SfosApplicationFilterPolicy -DefaultAction` | Cannot be changed after creation. | Recreate the policy if the default action needs to change. |
| `-Schedule` | An unrecognised schedule name is silently replaced with `'All The Time'` rather than rejected. | Verify the schedule name exists before using it. |
| Application filter categories | Fixed set of 26, defined by the firmware; there is no `New-` or `Remove-` cmdlet for them. | Use only `Get-`/`Set-SfosApplicationFilterCategory` and the member cmdlets. |
| `Set-SfosApplicationFilterCategory -Description` | Cannot be changed on this firmware; the cmdlet reads the category back afterwards and throws if the change was not applied. | Do not rely on `-Description` taking effect. |
| `-QoSPolicy` on a category | Only accepts a QoS policy that is itself scoped to applications. | Use an application-scoped QoS policy. |
| `-BandwidthUsageType` | Only takes effect together with a real (non-`None`) `-QoSPolicy` in the same request. | Always pass both together. |
| `Add-SfosApplicationFilterCategoryMember -QoSPolicy None` | Refused. | Use `Remove-SfosApplicationFilterCategoryMember` to drop an override instead. |
| `Get-SfosApplicationClassificationAssignment -ApplicationLike`/`-ClassificationLike` | Filter client-side; the firewall does not narrow the result set itself. | Expect the full result set to be retrieved and filtered locally. |
| `Set-SfosApplicationClassificationAssignment -Classification` | Only the value `New` is confirmed accepted on this firmware. | Do not assume other classification values work. |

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
