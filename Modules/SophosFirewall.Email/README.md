# SophosFirewall.Email

`SophosFirewall.Email` manages the PROTECT > Email area of a Sophos Firewall: SMTP and exception policies, address groups, data control lists, SPX encryption, and the mail configuration shared by both operating modes.

> **Risk:** `Set-SfosSMTPDeploymentMode` switches mail handling for the whole appliance immediately and device-wide; review the objects of both modes before flipping it.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Email -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosEmailConfiguration   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Read the mail configuration | `Get-SfosEmailConfiguration` |
| List SMTP policies | `Get-SfosSMTPPolicy` |
| Read the mail relay settings | `Get-SfosMailRelaySettings` |
| Create a host for later reference | `New-SfosIPHost -Name 'MailRelay' -HostType IP -IPAddress '192.0.2.50'` |
| Create an address group referenced by a policy | `New-SfosMTAAddressGroup -Name 'Partner domains' -GroupType EmailAddressOrDomain -Member 'partner.example.com'` |
| Create an SMTP policy against that group | `New-SfosSMTPPolicy -Name 'Partner mail' -DomainName 'Partner domains' -MalwareScanning Enable -DropMessageGreaterThan 51200` |
| Create an exception policy against a host object | `New-SfosMailExceptionPolicy -Name 'Relay bypass' -ForTheseSourceHost Enable -SourceHost 'MailRelay' -Antispam Enable` |

### Checking and switching the deployment mode

```powershell
Get-SfosSMTPDeploymentMode                                  # MTAMode: ON = MTA, OFF = legacy

Set-SfosSMTPDeploymentMode -MTAMode OFF                     # switch to legacy mail scanning
Set-SfosSMTPDeploymentMode -MTAMode ON                       # switch back to MTA mode
```

## Cmdlets

### MTA mode

| Cmdlet | Purpose |
|---|---|
| `Get-SfosSMTPPolicy` | Reads SMTP policies - the largest object of the area. |
| `New-SfosSMTPPolicy` | Creates an SMTP policy. |
| `Set-SfosSMTPPolicy` | Updates an SMTP policy. |
| `Remove-SfosSMTPPolicy` | Removes an SMTP policy. |
| `Get-SfosMailExceptionPolicy` | Reads exceptions from scanning and protection checks. |
| `New-SfosMailExceptionPolicy` | Creates an exception policy. |
| `Set-SfosMailExceptionPolicy` | Updates an exception policy. |
| `Remove-SfosMailExceptionPolicy` | Removes an exception policy. |
| `Get-SfosMTAAddressGroup` | Reads address groups: RBL lists, IP addresses, email addresses and domains. |
| `New-SfosMTAAddressGroup` | Creates an address group. |
| `Set-SfosMTAAddressGroup` | Updates an address group. |
| `Remove-SfosMTAAddressGroup` | Removes an address group. |
| `Get-SfosMTADataControlList` | Reads data control lists built from the signature catalogue. |
| `New-SfosMTADataControlList` | Creates a data control list. |
| `Set-SfosMTADataControlList` | Updates a data control list. |
| `Remove-SfosMTADataControlList` | Removes a data control list. |
| `Get-SfosMTASPXConfiguration` | Reads the SPX encryption settings. |
| `Set-SfosMTASPXConfiguration` | Updates the SPX encryption settings. |
| `Get-SfosMTASPXTemplate` | Reads SPX templates. |
| `New-SfosMTASPXTemplate` | Creates an SPX template. |
| `Set-SfosMTASPXTemplate` | Updates an SPX template. |
| `Remove-SfosMTASPXTemplate` | Removes an SPX template. |
| `Get-SfosAdvancedSMTPSetting` | Reads the advanced SMTP settings, including the BATV secret. |
| `Set-SfosAdvancedSMTPSetting` | Updates the advanced SMTP settings. |

### Legacy mode

| Cmdlet | Purpose |
|---|---|
| `Get-SfosAntiSpamRule` | Reads anti-spam rules. |
| `New-SfosAntiSpamRule` | Creates an anti-spam rule. |
| `Set-SfosAntiSpamRule` | Updates an anti-spam rule. |
| `Remove-SfosAntiSpamRule` | Removes an anti-spam rule. |
| `Get-SfosSMTPMalwareScanningPolicy` | Reads SMTP malware scanning policies. |
| `New-SfosSMTPMalwareScanningPolicy` | Creates an SMTP malware scanning policy. |
| `Set-SfosSMTPMalwareScanningPolicy` | Updates an SMTP malware scanning policy. |
| `Remove-SfosSMTPMalwareScanningPolicy` | Removes an SMTP malware scanning policy. |
| `Get-SfosAntiSpamEmailArchiver` | Reads email archivers. |
| `New-SfosAntiSpamEmailArchiver` | Creates an email archiver. |
| `Set-SfosAntiSpamEmailArchiver` | Updates an email archiver. |
| `Remove-SfosAntiSpamEmailArchiver` | Removes an email archiver. |
| `Get-SfosAntiSpamQuarantineDigestSettings` | Reads the quarantine digest settings. |
| `Set-SfosAntiSpamQuarantineDigestSettings` | Updates the quarantine digest settings. |
| `Get-SfosAVASAddressGroup` | Reads the legacy address groups. |
| `New-SfosAVASAddressGroup` | Creates a legacy address group. |
| `Set-SfosAVASAddressGroup` | Updates a legacy address group. |
| `Remove-SfosAVASAddressGroup` | Removes a legacy address group. |
| `Get-SfosDataControlList` | Reads the legacy data control lists. |
| `New-SfosDataControlList` | Creates a legacy data control list. |
| `Set-SfosDataControlList` | Updates a legacy data control list. |
| `Remove-SfosDataControlList` | Removes a legacy data control list. |
| `Get-SfosSPXConfiguration` | Reads the legacy SPX configuration. |
| `Set-SfosSPXConfiguration` | Updates the legacy SPX configuration. |
| `Get-SfosSPXTemplate` | Reads the legacy SPX templates. |
| `New-SfosSPXTemplate` | Creates a legacy SPX template. |
| `Set-SfosSPXTemplate` | Updates a legacy SPX template. |
| `Remove-SfosSPXTemplate` | Removes a legacy SPX template. |

### Shared by both shapes

| Cmdlet | Purpose |
|---|---|
| `Get-SfosEmailConfiguration` | Reads the mail configuration: general settings, SMTP/S and POP/IMAP, TLS. |
| `Set-SfosEmailConfiguration` | Updates the mail configuration. |
| `Get-SfosMailMalwareProtection` | Reads the malware protection settings for mail. |
| `Set-SfosMailMalwareProtection` | Updates the malware protection settings for mail. |
| `Get-SfosPOPIMAPScanningPolicy` | Reads POP/IMAP scanning policies. |
| `New-SfosPOPIMAPScanningPolicy` | Creates a POP/IMAP scanning policy. |
| `Set-SfosPOPIMAPScanningPolicy` | Updates a POP/IMAP scanning policy. |
| `Remove-SfosPOPIMAPScanningPolicy` | Removes a POP/IMAP scanning policy. |
| `Get-SfosAntiSpamTrustedDomain` | Reads trusted domains. |
| `New-SfosAntiSpamTrustedDomain` | Adds a trusted domain. |
| `Remove-SfosAntiSpamTrustedDomain` | Removes a trusted domain. |
| `Get-SfosSMTPDeploymentMode` | Reads whether the appliance runs MTA mode or legacy mail scanning. |
| `Set-SfosSMTPDeploymentMode` | Switches between the two. Marked high impact - automation needs `-Confirm:$false`. |

A trusted domain carries nothing but its name, so there is no `Set-` cmdlet for it.

### Read-only

These control how the appliance accepts and forwards mail; write paths are deliberately not implemented.

| Cmdlet | Purpose |
|---|---|
| `Get-SfosMailRelaySettings` | Reads the relay settings. |
| `Get-SfosSmarthostSettings` | Reads the smarthost settings. |
| `Get-SfosMTABlockedSender` | Reads the blocked sender list. |
| `Get-SfosDKIMSigning` | Reads the DKIM signing entries. |
| `Get-SfosDKIMVerification` | Reads the DKIM verification settings. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Set-SfosSMTPDeploymentMode` | Switches mail handling for the whole appliance immediately, with no reboot in between; marked high impact. | Pass `-Confirm:$false` in automation; compare the objects of both shapes before and after the switch. |
| MTA/legacy write gate | A `545` status (`MTAModeDisableCheck`) on a write is decided per object, not per shape - some legacy objects (address groups, email archiver) still accept writes while in MTA mode, and the reverse holds in legacy mode. | Do not assume every object of the inactive shape is read-only; try the write and check the status code. |
| `New-`/`Set-SfosMailExceptionPolicy -SourceHost`, `New-`/`Set-SfosSMTPPolicy -DomainName` | Take the name of an existing object (a host, or an `MTAAddressGroup` of type `EmailAddressOrDomain`), not a literal value; a literal is refused with `501`. | Create the referenced host or address group first, then pass its name. |
| `Set-SfosSMTPPolicy -MalwareScanning` / `-DropMessageGreaterThan` | The firewall accepts both on create but never returns them on read, so they cannot be preserved across an update. | Both parameters are mandatory on `Set-SfosSMTPPolicy`; always pass the value you want. |
| `New-`/`Set-SfosAntiSpamEmailArchiver` recipient | Only the value `Any` is kept; another address alone is refused, and the same address alongside `Any` is accepted with `200` and then silently dropped. | Use `Any` as the recipient. |
| `Set-SfosAntiSpamQuarantineDigestSettings` | Reports its write status at two separate roots; the settings sub-block refuses even an unchanged round trip with `501`. | Treat writes to this cmdlet as unreliable; verify the result after every call. |
| `Set-SfosMTASPXConfiguration -AllowedNetwork` | No tested value is accepted - every variant tried is refused with `501`. | Clear the field or leave it out of the call. |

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
