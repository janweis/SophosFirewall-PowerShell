# SophosFirewall.Administration

`SophosFirewall.Administration` manages the SYSTEM > Administration area of a Sophos Firewall: notification, SNMP, system time, end-user messages, appliance access, admin settings (including the separate password complexity policies for administrator and User accounts), Local Service ACL, XML API access, appliance identity, and restart/shutdown/factory reset.

> **Risk:** Several cmdlets can end the current session with no way back through this API - `Reset-SfosToFactoryDefaults` wipes the appliance to factory defaults, and `Disable-SfosAPIAccess` turns the API off for everyone.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Administration -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosAdminSettings   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Read the mail notification settings | `Get-SfosNotification` |
| Update the notification sender address | `Set-SfosNotification -SenderAddress 'firewall-alerts@example.com'` |
| Read the appliance time zone | `Get-SfosTime` |
| Update the appliance time zone | `Set-SfosTime -TimeZone 'Europe/Berlin'` |
| Create an SNMP community | `New-SfosSNMPCommunity -Name 'Monitoring' -CommunityString $secret -AuthorizedHostIpv4 '198.51.100.50' -AcceptQueries 'True'` |
| List SNMP communities | `Get-SfosSNMPCommunity` |
| Remove an SNMP community | `Remove-SfosSNMPCommunity -Name 'Monitoring'` |
| Read the password policy for user accounts | `Get-SfosUserPasswordComplexity` |
| Raise the minimum user account password length | `Set-SfosUserPasswordComplexity -MinimumPasswordLengthValue 12` |
| Preview a factory reset | `Reset-SfosToFactoryDefaults -WhatIf` |

### Appliance access

```powershell
Get-SfosApplianceAccess | Format-List

# Preview the change before sending it
Set-SfosApplianceAccess -Ping 'LAN', 'WiFi', 'DMZ' -WhatIf
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosNotification` | Reads the mail server notification settings. |
| `Send-SfosNotificationTestMail` | Sends a test message using the stored notification mail settings. |
| `Set-SfosNotification` | Updates the mail server notification settings. |
| `Get-SfosSNMPAgentConfiguration` | Reads the SNMP agent configuration. |
| `Set-SfosSNMPAgentConfiguration` | Updates the SNMP agent configuration. |
| `Get-SfosSNMPCommunity` | Reads SNMP communities. |
| `New-SfosSNMPCommunity` | Creates an SNMP community. |
| `Set-SfosSNMPCommunity` | Updates an SNMP community. |
| `Remove-SfosSNMPCommunity` | Removes an SNMP community. |
| `Get-SfosSNMPv3User` | Reads SNMPv3 users. |
| `New-SfosSNMPv3User` | Creates an SNMPv3 user. |
| `Set-SfosSNMPv3User` | Updates an SNMPv3 user. |
| `Remove-SfosSNMPv3User` | Removes an SNMPv3 user. |
| `Get-SfosTime` | Reads the appliance time zone and clock. |
| `Set-SfosTime` | Updates the appliance time zone and clock. |
| `Get-SfosMessages` | Reads the customizable end-user messages. |
| `Set-SfosMessages` | Updates the customizable end-user messages. |
| `Get-SfosNetFlowConfiguration` | Reads the Netflow collector server list. |
| `Set-SfosNetFlowConfiguration` | Updates the Netflow collector server list. |
| `Get-SfosApplianceAccess` | Reads the zone-per-service access matrix. |
| `Set-SfosApplianceAccess` | Updates the zone-per-service access matrix. |
| `Get-SfosAdminSettings` | Reads the admin settings singleton. |
| `Set-SfosWebAdminSettings` | Updates the web admin and portal HTTPS settings. |
| `Set-SfosLoginSecurity` | Updates the admin login security policy. |
| `Set-SfosAdminPasswordComplexity` | Updates the password complexity policy for administrator accounts. |
| `Get-SfosUserPasswordComplexity` | Reads the password complexity policy for user accounts (web admin console, not the XML API). |
| `Set-SfosUserPasswordComplexity` | Updates the password complexity policy for user accounts (web admin console, not the XML API). |
| `Set-SfosLoginDisclaimer` | Updates the admin login disclaimer toggle. |
| `Enable-SfosLoginDisclaimer` | Turns on the admin login disclaimer banner. |
| `Disable-SfosLoginDisclaimer` | Turns off the admin login disclaimer banner. |
| `Get-SfosHostname` | Reads the appliance host name and description. |
| `Set-SfosHostname` | Updates the appliance host name and description. |
| `Get-SfosApplianceInfo` | Reads the appliance's host name, model, serial number and firmware version (partly web admin interface, not the XML API). |
| `Reset-SfosToFactoryDefaults` | Resets the appliance to its factory default configuration. |
| `Set-SfosAdminPassword` | Changes the password of the built-in administrator account. |
| `Get-SfosLocalServiceACL` | Reads Local Service ACL rules. |
| `New-SfosLocalServiceACL` | Creates a Local Service ACL rule. |
| `Set-SfosLocalServiceACL` | Updates a Local Service ACL rule. |
| `Remove-SfosLocalServiceACL` | Removes a Local Service ACL rule. |
| `Restart-SfosFirewall` | Restarts the appliance (web admin console, not the XML API). |
| `Stop-SfosFirewall` | Shuts the appliance down (web admin console, not the XML API). |
| `Get-SfosAPIAccess` | Reads whether the XML API is enabled and which IP host objects may reach it (web admin interface, not the XML API). |
| `Enable-SfosAPIAccess` | Switches the XML API on, keeping the current allowed host list. |
| `Disable-SfosAPIAccess` | Switches the XML API off. Ends this module suite's own access to the appliance. |
| `Add-SfosAPIAccessAllowedHost` | Adds an existing IP host object to the API access allowed host list. |
| `Remove-SfosAPIAccessAllowedHost` | Removes an IP host object from the API access allowed host list. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Set-SfosApplianceAccess` | Replaces the zone list of every service you pass, keeps the current list for services you omit. `Https` and `SSH` carry the management session's own access. | Check `Get-SfosApplianceAccess` first; removing the zone your web admin or API session comes from makes the appliance unreachable. Preview with `-WhatIf`. |
| `Set-SfosWebAdminSettings` / `Set-SfosLoginSecurity` | Change the HTTPS port and login policy the current admin session depends on. | Check the current values first; a wrong value can end the session with no way to sign back in remotely. |
| `New-`/`Set-`/`Remove-SfosLocalServiceACL` | Control which zones and source hosts may reach the appliance's management services. | A rule that excludes your own zone/host, or an `Action drop` rule placed ahead of your own access, can cut off the path used to fix it - verify placement before applying. |
| `Reset-SfosToFactoryDefaults` | Wipes the appliance configuration back to factory defaults. This is the API's `DefaultConfigurationLanguage` field; the name suggests a language setting, but the effect is a full reset. | The cmdlet prompts for confirmation unless `-Confirm:$false` is passed - do not pass that switch without meaning it. |
| `Set-SfosAdminPassword` | Changes the password of the built-in `admin` account, not the account the module uses to sign in to the API - normally two different accounts. A wrong current password is rejected but reported as an error about a deleted object, unrelated to the actual problem. | Read that error as "current password incorrect" and retry with the correct value. |
| `Send-SfosNotificationTestMail` | Sends the test message through the web admin console, not the XML API, so it can change or break on a firmware update. The stored TLS certificate and mail server password cannot be read back and are not sent, so a server that requires authentication rejects the message for that reason alone. | Where the mail server needs authentication, read a delivery failure as a limitation of the test path, not as a defect in the stored settings. |
| `Set-SfosNotification` | Cannot change `SmtpPort`, `NotificationServer` or `ManagementInterface` on this firmware - the request succeeds but the values stay unchanged. | Do not rely on those three fields being updated; verify with `Get-SfosNotification`. |
| `Set-SfosSNMPAgentConfiguration` | Requires both `Location` and `Name` on every update, even when only one field is being changed. | Always pass non-empty values for both `-Location` and `-Name`. |
| `Set-SfosSNMPv3User` | Requires `-AuthenticationPassword` and `-EncryptionPassword` on every update. There is no way to keep the stored secrets while changing another field. | Always supply both passwords on every update. |
| `Set-SfosMessages` | Partial update: only the fields you pass change. Trailing whitespace is trimmed from every text the firewall stores, and two of the default texts end in it - the admin login disclaimer and the invalid-credentials message - so those two cannot be written back exactly as shipped. The documented reset to defaults has no effect on this firmware, so there is no reset cmdlet for the message texts. | Save the current texts with `Get-SfosMessages` before changing any of them; restore a field by writing its original text back. |
| `Set-SfosNetFlowConfiguration` | `-ServerName`, `-NetflowServer` and `-NetflowServerPort` are parallel arrays; any array left out is filled from the current configuration. There is no cmdlet to remove a single server. | To clear the whole list, pass all three arrays empty: `Set-SfosNetFlowConfiguration -ServerName @() -NetflowServer @() -NetflowServerPort @()`. |
| `Restart-SfosFirewall` / `Stop-SfosFirewall` | Not part of the documented XML API - both go through the same undocumented web admin console access as the log viewer in `SophosFirewall.Diagnostics`, so they can change or break on a firmware update without notice. `Stop-SfosFirewall` has no counterpart to switch the appliance back on. How long a restart takes depends on the appliance's hardware and configuration. | Power the appliance back on physically or through the hypervisor/virtualization console after `Stop-SfosFirewall`; do not rely on a fixed restart duration. |
| `Get-SfosAPIAccess`, `Enable-SfosAPIAccess`, `Disable-SfosAPIAccess`, `Add-`/`Remove-SfosAPIAccessAllowedHost` | Not part of the documented XML API - the SYSTEM > Administration > API access screen has no XML operation at all; they reach it through the web admin interface's own undocumented REST API, so they can change or break on a firmware update without notice. There is no `Set-` cmdlet. | Maintain the allowed host list with `Add-`/`Remove-`, not a full replace. |
| `Get-SfosAdminSettings` / `Set-SfosAdminPasswordComplexity` / `Get-`/`Set-SfosUserPasswordComplexity` | Two separate password policies share one screen: `Set-SfosAdminPasswordComplexity` covers administrator accounts, `Set-SfosUserPasswordComplexity` covers user accounts. `Get-SfosAdminSettings` returns `UserPasswordComplexitySettings` as `$null` - this firmware never sends that block through the XML API. | Read the user account policy with `Get-SfosUserPasswordComplexity`, and check which of the two policies you are editing before writing. |
| `Get-`/`Set-SfosUserPasswordComplexity` | Not part of the documented XML API - both go through the web admin console, so they can change or break on a firmware update without notice. A write replaces the whole set of requirements, so `Set-` reads the current policy first and writes it back complete. | Pass only the requirements you want to change. |
| `Set-SfosUserPasswordComplexity -PasswordComplexityCheck 'Disable'` | Destructive: switching the policy off discards every requirement stored with it. All four requirements are cleared and the minimum length falls back to 8. Switching it back on restores nothing - `-PasswordComplexityCheck 'Enable'` on its own is refused, because a request with no requirement left switches the policy off again. | Save the policy with `Get-SfosUserPasswordComplexity` before switching it off, and pass every value again when switching it back on, in one call. |
| `Set-SfosUserPasswordComplexity` while the policy is off | The requirement parameters cannot be set while the policy is off. The firewall answers success and stores nothing: the value cannot be read back and does not reappear when the policy is switched on. The cmdlet refuses that combination and never switches the policy on by itself. The web admin console has the same restriction and enforces it by locking the fields; the API does not. | Switch the policy on and set its requirements in the same call: `Set-SfosUserPasswordComplexity -PasswordComplexityCheck 'Enable' -MinimumPasswordLength 'Enable' -MinimumPasswordLengthValue 10 -IncludeAlphabeticCharacters 'Enable' -IncludeNumericCharacter 'Enable' -IncludeSpecialCharacter 'Enable'`. |
| `Get-SfosApplianceInfo` | Reads its host name and version attributes through the documented XML API, but `Model`, `SerialNumber`, `FirmwareVersion` and `FirmwareVersionRaw` come from the undocumented web admin interface and can change or break on a firmware update without notice. | Treat those four fields as best-effort; a value it cannot find is returned as `$null` rather than guessed. |
| `Remove-SfosSNMPCommunity`, `Remove-SfosSNMPv3User`, `Remove-SfosLocalServiceACL` | Ask for confirmation by default - deleting is the direction with no way back, and the firewall keeps no copy. An SNMPv3 user in particular cannot be recreated from a read, because the firewall never returns its two passwords. Every other write cmdlet in this module writes without prompting. | Pass `-Confirm:$false` in scripts, and note both passwords before removing an SNMPv3 user. |
| **`Disable-SfosAPIAccess` (lock-out risk)** | Switches off the XML management API for the whole appliance, not just this session. The moment it succeeds, every cmdlet in this module suite loses access, including this module's own cmdlets, and the only ways back are the web admin console or the appliance's command-line console - there is no cmdlet here that turns it on again. The appliance also refuses to have zero allowed hosts while API access is on, so `Remove-SfosAPIAccessAllowedHost` refuses to remove the last remaining host in that state. | Always run `Disable-SfosAPIAccess` with `-WhatIf` first, and confirm you have another way to reach the appliance before running it for real. |

## Requirements

- `SophosFirewall.Core` (installed automatically as a dependency)
- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API
- A firewall account with administrative permission

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [SophosFirewall.Core](../SophosFirewall.Core/README.md)
- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
