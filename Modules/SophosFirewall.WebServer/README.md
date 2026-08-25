# SophosFirewall.WebServer

`SophosFirewall.WebServer` manages published web servers (reverse proxy / WAF), their protection and authentication policies, authentication form templates, and slow HTTP protection settings on a Sophos Firewall.

> **Risk:** Publishing a web server exposes it directly to inbound traffic from outside as soon as the object exists.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.WebServer -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosWebServer   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Create the host object a web server points at | `New-SfosIPHost -Name 'IntranetServerHost' -HostType IP -IPAddress '192.0.2.50'` |
| Publish a web server | `New-SfosWebServer -Name 'IntranetServer' -HostName 'IntranetServerHost' -PortNumber 8080` |
| Create a protection policy | `New-SfosWebServerProtectionPolicy -Name 'IntranetProtection' -Mode Reject -RequestSizeLimitMB 10 -AntiVirus Enable -AVMode DualScan` |
| Read protection policies matching a name | `Get-SfosWebServerProtectionPolicy -NameLike 'Exchange'` |
| Create an authentication policy | `New-SfosWebServerAuthenticationPolicy -Name 'IntranetAuth' -VirtualWebserverMode Basic -FrontendRealm 'intranetrealm' -BasicPrompt 'Please sign in.' -RealWebserverMode Basic -UsernameAffix Basic` |
| Read slow HTTP protection settings | `Get-SfosWebServerSlowHTTPProtectionSettings` |

### Publish a web server

```powershell
# The host is an existing host object, not an address
New-SfosIPHost -Name 'IntranetServerHost' -HostType IP -IPAddress '192.0.2.50'
New-SfosWebServer -Name 'IntranetServer' -HostName 'IntranetServerHost' -PortNumber 8080
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosWebServer` | Reads published web servers. |
| `New-SfosWebServer` | Publishes a web server. |
| `Set-SfosWebServer` | Updates a published web server. |
| `Remove-SfosWebServer` | Removes a published web server. |
| `Get-SfosWebServerProtectionPolicy` | Reads protection policies. |
| `New-SfosWebServerProtectionPolicy` | Creates a protection policy. |
| `Set-SfosWebServerProtectionPolicy` | Updates a protection policy. |
| `Remove-SfosWebServerProtectionPolicy` | Removes a protection policy. |
| `Get-SfosWebServerAuthenticationPolicy` | Reads authentication policies. |
| `New-SfosWebServerAuthenticationPolicy` | Creates an authentication policy. |
| `Set-SfosWebServerAuthenticationPolicy` | Updates an authentication policy. |
| `Remove-SfosWebServerAuthenticationPolicy` | Removes an authentication policy. |
| `Get-SfosWebServerAuthenticationTemplate` | Downloads an authentication form template. |
| `New-SfosWebServerAuthenticationTemplate` | Uploads a new authentication form template. |
| `Set-SfosWebServerAuthenticationTemplate` | Replaces the template (and assets) of an authentication form template. |
| `Remove-SfosWebServerAuthenticationTemplate` | Removes an authentication form template. |
| `Get-SfosWebServerSlowHTTPProtectionSettings` | Reads the slow HTTP protection settings. |
| `Set-SfosWebServerSlowHTTPProtectionSettings` | Updates the slow HTTP protection settings. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `New-`/`Set-SfosWebServerAuthenticationTemplate` | Templates can be created and changed, but not removed through the API; `Set-*` cannot read-modify-write because `Get` never returns parsed fields, so it always uploads a full replacement. | Remove a template through the web admin console; pass `-AssetFile` on every `Set-*` call if existing assets should be kept. |
| Authentication template content | The firewall corrupts any stored template byte `0x80` or higher on the way back out; plain-ASCII HTML round-trips, accented characters and curly quotes do not. | Keep authentication templates plain-ASCII. |
| `New-`/`Set-SfosWebServerAuthenticationTemplate -AssetFile` | Accepted and uploaded, but the firewall silently discards it - it never appears in a later `Get`, although the call answers `200`. | Do not rely on `-AssetFile` to attach a stylesheet or other asset file. |
| `Get-SfosWebServerAuthenticationTemplate` | A template that exists is returned as the raw archive the firewall sends (`application/octet-stream`), not as parsed fields; only the empty result is XML. | Treat the output as an opaque archive, not as object properties. |
| `Remove-SfosWebServerAuthenticationTemplate` | The firewall answers every template removal with `200`, whether or not anything was actually removed. | The cmdlet checks the object exists first and reads it back afterwards, throwing if it is still present; removal itself still requires the web admin console. |
| `New-`/`Set-SfosWebServer -HostName` | Must name an existing `IPHost` of type `IP`; a raw IP address or a built-in system host is rejected with `501`. | Create the host with `New-SfosIPHost -HostType IP` first. |
| `New-SfosWebServerAuthenticationPolicy -FrontendRealm` | Mandatory although neither the attribute table nor the sample XML of the API documentation mentions it; omitting it fails every create with `501`. | Always pass `-FrontendRealm`. |
| `New-`/`Set-SfosWebServerProtectionPolicy -RequestSizeLimitMB` / `-Megabytes` | Two size fields with different units: `-RequestSizeLimitMB` is converted to and from bytes on the wire; `-Megabytes`, the virus-scanning size cap, is stored and returned as sent. | Do not assume the same conversion applies to both fields. |
| `Get-Sfos*` filters | Server-side filtering works only for `-NameLike` (plus `-DescriptionLike` on protection policies and `-VirtualWebserverMode` on authentication policies); filtering a protection policy on `Mode` returns an empty result even when a match exists. | Filter on `Mode` (and any other unsupported field) client-side instead. |
| `Set-SfosWebServerSlowHTTPProtectionSettings` | Replaces the whole configuration object; reads the current values first and overrides only what is passed, but `-NetworkExceptionHost` is replaced outright - an empty array clears the list. | Pass the full list of exception hosts that should remain, not just the change. |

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
