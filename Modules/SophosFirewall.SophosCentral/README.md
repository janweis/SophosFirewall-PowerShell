# SophosFirewall.SophosCentral

`SophosFirewall.SophosCentral` manages the SYSTEM > Sophos Central switches on a Sophos Firewall: centralized reporting, management from Sophos Central, configuration backup, and Synchronized Security.

> **Risk:** Turning `UseCentralReporting` or `CMStatus` off takes effect immediately; turning either back on through this module is accepted (`200`) but has no effect until a Sophos Central super admin approves it in the cloud console.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.SophosCentral -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosCentralManagement   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Read the four cloud central management switches | `Get-SfosCentralManagement` |
| Read the Security Heartbeat and Synchronized Application Control settings | `Get-SfosSynchronizedSecurity` |
| Turn off centralized reporting | `Set-SfosCentralManagement -UseCentralReporting Disable -Confirm:$false` |
| Confirm the change took effect | `Get-SfosCentralManagement` |

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosCentralManagement` | Reads the four cloud central management switches: configuration backup, join method, centralized reporting, management from Sophos Central. |
| `Get-SfosSynchronizedSecurity` | Reads the Security Heartbeat and Synchronized Application Control settings. |
| `Set-SfosCentralManagement` | Updates those switches, reading the current object first and resending every field. |
| `Set-SfosSynchronizedSecurity` | Updates the Security Heartbeat and Synchronized Application Control settings, reading the current object first and resending every field. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| Registration | There is no `New-`, `Set-` or `Remove-` cmdlet to register a firewall with Sophos Central, clear a registration, or disable management from Central. | Register through the web admin console; use this module only for the switches. |
| `Set-SfosCentralManagement -UseCentralReporting` / `-CMStatus` | Turning either off takes effect immediately; turning either back on is accepted with `200` but not applied until a Sophos Central super admin runs *Accept services* in the cloud console. | Treat every switch as one-way; turn a switched-off service back on through the Sophos Central console, not through another call to this cmdlet. |
| `Get-SfosCentralManagement` field values | `UseCentralReporting` and `CMStatus` can read the undocumented value `WaitingForApproval` while a service change awaits cloud approval. | Expect three possible values, not two, when polling these fields. |
| `Set-SfosCentralManagement` | Reads the object back after every write and throws if a requested change did not take effect. | Rely on the thrown error, not the `200` status code, to know whether a write worked. |
| `Set-SfosCentralManagement -FWBackup` | Refuses to set `FWBackup` to `BackupEnable` while the resolved `CMStatus` is `Disable`. | Set `CMStatus` to `Enable` first, or in the same call. |
| `UseCentralReporting`, `CMStatus` | Undocumented - absent from both the attribute table and the sample XML of the vendor API reference; only a live object shows them. | Trust `Get-SfosCentralManagement` output over the vendor documentation for these two fields. |
| Registration state | No API entity reports whether the firewall is actually registered with Sophos Central; `CMStatus = Enable` only means the switch is set. | Check the web admin console for the actual registration state. |
| `Get-/Set-SfosSynchronizedSecurity` | Go through the web admin interface's own undocumented JSON REST endpoint (`/synchronized-security/settings`), not the XML management API. | Expect this pair to be more likely to break on a firmware update than the XML-based cmdlets. |

## Requirements

- `SophosFirewall.Core` (installed automatically as a dependency)
- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API
- A firewall account with administrative permission, already registered with Sophos Central for the switches to have any effect

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [SophosFirewall.Core](../SophosFirewall.Core/README.md)
- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
