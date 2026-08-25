# SophosFirewall.Web

`SophosFirewall.Web` manages the Web Protection area of a Sophos Firewall: URL groups, file types, web categories, user activities, web filter policies and exceptions, surfing quota policies, content condition lists, and the web protection settings singletons.

> **Risk:** Web filter policy and exception changes take effect on live web traffic immediately.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Web -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosWebFilterURLGroup -NameLike 'Blocked-Sites'   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Create a URL group | `New-SfosWebFilterURLGroup -Name 'Blocked-Sites' -Members 'blocked.example.com' -Description 'Manually blocked'` |
| List URL groups | `Get-SfosWebFilterURLGroup -NameLike 'Blocked-Sites'` |
| Add a URL to a group | `Add-SfosWebFilterURLGroupMember -Name 'Blocked-Sites' -Members 'blocked2.example.com'` |
| Remove a URL group | `Remove-SfosWebFilterURLGroup -Name 'Blocked-Sites'` |
| Update a web filter policy | `Set-SfosWebFilterPolicy -Name 'Restrict-Extreme' -Description 'Updated'` |
| Create a content condition list | `New-SfosContentConditionList -Name 'Sensitive-Terms' -ContentStrings 'foo', 'bar' -Description 'Test list'` |
| Look up the category of an address | `Resolve-SfosWebFilterCategory -Url 'www.example.com'` |
| Read the web filter settings singleton | `Get-SfosWebFilterSettings` |
| Update the web filter settings singleton | `Set-SfosWebFilterSettings -WebCaching 'Enable'` |

### Web filter policy

```powershell
$category = New-SfosWebFilterPolicyCategory -ID 'Extreme' -Type WebCategory
$rule = New-SfosWebFilterPolicyRule -Category $category -HTTPAction Deny -HTTPSAction Deny
New-SfosWebFilterPolicy -Name 'Restrict-Extreme' -DefaultAction Allow -DownloadFileSizeRestriction 0 -Rule $rule

Add-SfosWebFilterPolicyRule -Name 'Restrict-Extreme' -Rule $rule
Set-SfosWebFilterPolicy -Name 'Restrict-Extreme' -Description 'Updated'
Remove-SfosWebFilterPolicy -Name 'Restrict-Extreme'
```

### Content condition lists

```powershell
New-SfosContentConditionList -Name 'Sensitive-Terms' -ContentStrings 'foo', 'bar' -Description 'Test list'
$key = (Get-SfosContentConditionList -NameLike 'Sensitive-Terms').Key
Add-SfosContentConditionListMember -Key $key -ContentStrings 'baz'
Remove-SfosContentConditionList -Key $key
# addressed by Key, not Name - Set-, Remove- and the member cmdlets all take -Key
```

### Looking up a category for an address

```powershell
Resolve-SfosWebFilterCategory -Url 'www.example.com'
'www.a.example.com', 'www.b.example.com' | Resolve-SfosWebFilterCategory
```

### Web protection settings

```powershell
Get-SfosWebFilterSettings
Set-SfosWebFilterSettings -WebCaching 'Enable'
```

## Cmdlets

### URL groups

| Cmdlet | Purpose |
|---|---|
| `Get-SfosWebFilterURLGroup` | Retrieves URL groups. |
| `New-SfosWebFilterURLGroup` | Creates a URL group. |
| `Set-SfosWebFilterURLGroup` | Updates a URL group. |
| `Remove-SfosWebFilterURLGroup` | Removes a URL group. |
| `Add-SfosWebFilterURLGroupMember` | Adds URLs to a URL group. |
| `Remove-SfosWebFilterURLGroupMember` | Removes URLs from a URL group. |

### File types

| Cmdlet | Purpose |
|---|---|
| `Get-SfosFileType` | Retrieves file type objects. |
| `New-SfosFileType` | Creates a file type object. |
| `Set-SfosFileType` | Updates a file type object. |
| `Remove-SfosFileType` | Removes a file type object. |

### Web categories

| Cmdlet | Purpose |
|---|---|
| `Get-SfosWebFilterCategory` | Retrieves web categories. |
| `New-SfosWebFilterCategory` | Creates a local or external web category. |
| `Set-SfosWebFilterCategory` | Updates a web category. |
| `Remove-SfosWebFilterCategory` | Removes a web category. |
| `Resolve-SfosWebFilterCategory` | Looks up which category the firewall currently assigns to a given address. |

### User activities

| Cmdlet | Purpose |
|---|---|
| `Get-SfosUserActivity` | Retrieves user activity objects. |
| `New-SfosUserActivity` | Creates a user activity object. |
| `Set-SfosUserActivity` | Updates a user activity object. |
| `Remove-SfosUserActivity` | Removes a user activity object. |
| `Add-SfosUserActivityMember` | Adds category references to a user activity. |
| `Remove-SfosUserActivityMember` | Removes category references from a user activity. |

### Web filter exceptions

| Cmdlet | Purpose |
|---|---|
| `Get-SfosWebFilterException` | Retrieves web filter exceptions. |
| `New-SfosWebFilterException` | Creates a web filter exception. |
| `Set-SfosWebFilterException` | Updates a web filter exception. |
| `Remove-SfosWebFilterException` | Removes a web filter exception. |

### Web filter policies

| Cmdlet | Purpose |
|---|---|
| `Get-SfosWebFilterPolicy` | Retrieves web filter policies. |
| `New-SfosWebFilterPolicy` | Creates a web filter policy. |
| `Set-SfosWebFilterPolicy` | Updates a web filter policy. |
| `Remove-SfosWebFilterPolicy` | Removes a web filter policy. |
| `New-SfosWebFilterPolicyCategory` | Builds a category reference for a policy rule. |
| `New-SfosWebFilterPolicyRule` | Builds a rule for a policy's rule list. |
| `Add-SfosWebFilterPolicyRule` | Appends a rule to an existing policy's rule list. |
| `Remove-SfosWebFilterPolicyRule` | Removes a rule from a policy's rule list by index. |

### Surfing quota policies

| Cmdlet | Purpose |
|---|---|
| `Get-SfosSurfingQuotaPolicy` | Retrieves surfing quota policies. |
| `New-SfosSurfingQuotaPolicy` | Creates a cyclic or non-cyclic quota policy. |
| `Set-SfosSurfingQuotaPolicy` | Updates a surfing quota policy. |
| `Remove-SfosSurfingQuotaPolicy` | Removes a surfing quota policy. |

### Content condition lists

| Cmdlet | Purpose |
|---|---|
| `Get-SfosContentConditionList` | Retrieves content condition lists. |
| `New-SfosContentConditionList` | Creates a content condition list. |
| `Set-SfosContentConditionList` | Updates a content condition list, addressed by Key. |
| `Remove-SfosContentConditionList` | Removes a content condition list, addressed by Key. |
| `Add-SfosContentConditionListMember` | Adds content strings to a list. |
| `Remove-SfosContentConditionListMember` | Removes content strings from a list. |

### Web protection settings

| Cmdlet | Purpose |
|---|---|
| `Get-SfosMalwareProtection` | Reads the malware protection settings. |
| `Set-SfosMalwareProtection` | Updates the malware protection settings. |
| `Get-SfosWebFilterSettings` | Reads the web filter settings. |
| `Set-SfosWebFilterSettings` | Updates the web filter settings; `-TopImageFile`/`-BottomImageFile` upload the block/warn page images. |
| `Get-SfosWebFilterProtectionSettings` | Reads the web filter protection settings. |
| `Set-SfosWebFilterProtectionSettings` | Updates the web filter protection settings. |
| `Get-SfosWebFilterAdvancedSettings` | Reads the web filter advanced settings. |
| `Set-SfosWebFilterAdvancedSettings` | Updates the web filter advanced settings. |
| `Get-SfosWebFilterNotificationSettings` | Reads the web filter notification settings (override flags, denied message image). |
| `Set-SfosWebFilterNotificationSettings` | Updates the web filter notification settings. |
| `Get-SfosDefaultWebFilterNotificationSettings` | Reads the default web filter notification message text. |
| `Set-SfosDefaultWebFilterNotificationSettings` | Updates the default web filter notification message text. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Remove-SfosFileType` | Does not delete the object on this firmware, for any file type, including one that is not referenced anywhere. | Do not rely on it to free up a file type name; treat the object as permanent. |
| `Set-SfosUserActivity` | Always sends a new name, defaulting to the object's current name when `-NewName` is not supplied; the field cannot be omitted. | Pass `-NewName` explicitly if you want to be certain which name is applied. |
| `Set-SfosWebFilterCategory -Url` | Only grows the external URL list; sending fewer URLs, or an empty list, does not remove any of the previously stored ones. | Use a new category, or accept that the URL list only accumulates. |
| `New-SfosWebFilterPolicyRule -HTTPAction`/`-HTTPSAction` | Do not accept `Log`; every value tried was rejected. | Use `Allow`, `Deny`, `Warn` or `Quota` instead. |
| Predefined web filter policies | Carry no protection flag. `Set-SfosWebFilterPolicy` or the rule cmdlets against `Default Policy` overwrite its live rule list with no warning from the firewall. | Verify `-Name` before scripting bulk changes. |
| `Get-SfosContentConditionList -NameLike`/`-DescriptionLike` | Filter client-side. Its objects are addressed by `Key`, not `Name`. | Use `-Key` with `Set-SfosContentConditionList`, `Remove-SfosContentConditionList` and the member cmdlets. |
| `Set-SfosFileType` | Has no `-Template` parameter; `Get-SfosFileType` never returns the field. | Set the template only once, at creation with `New-SfosFileType`. |
| `AntiVirusFTP`, `HTTPSConfiguration`, `WebProxyConfiguration`, `WebFilterUserNotificationSettings` | Have no cmdlet of their own in the API documentation. | Reach their fields through `WebFilterProtectionSettings`, `WebFilterAdvancedSettings` and `WebFilterSettings` instead. |
| `Resolve-SfosWebFilterCategory` | Does not use the XML API: it signs in to the firewall's web admin console the way a browser does, an undocumented path that can change or break on a firmware update without notice. | Expect this cmdlet to be firmware-sensitive; verify after an update. |
| `WebFilterNotificationSettings` vs `DefaultWebFilterNotificationSettings` | Two separate entities: override flags and the denied message image versus around 70 notification message texts. | Do not confuse the two cmdlet pairs. |
| `Set-SfosWebFilterSettings -TopImageFile`/`-BottomImageFile` | Write-only: `Get-SfosWebFilterSettings` never returns them, so an upload cannot be read back or verified through the API; whether omitting them on a later update clears a previously uploaded image is unmeasured. | Confirm the block/warn page visually after upload; do not rely on a read-back. |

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
