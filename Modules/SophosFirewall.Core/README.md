# SophosFirewall.Core

Transport layer of the module suite; most callers only need `Connect-SfosFirewall` and `Disconnect-SfosFirewall`.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Core -Repository PSGallery -Scope CurrentUser   # installing any area module pulls this in as well
```

## Run this first

```powershell
$cred = Get-Credential
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential $cred -SkipCertificateCheck   # lab only

Get-SfosSession   # read-only

Disconnect-SfosFirewall
```

Fails? -> [Setup and troubleshooting](#setup-and-troubleshooting)

## Setup and troubleshooting

### Enable API access on the appliance

1. In the appliance's web admin interface, go to **SYSTEM > Administration > API access**.
2. Turn API access on; the allowed-host list needs at least one entry and accepts at most 64.
3. Add the IP host object(s) the connecting client uses, and make sure the connecting account has API access permission.

### Common errors

| Symptom | Cause | Fix |
|---|---|---|
| `Connect-SfosFirewall` times out on port 4444 | XML API access is off, the client is not on the allowed-host list, or a network ACL blocks the port | Enable API access and add the host under SYSTEM > Administration > API access |
| Certificate error on connect | The appliance presents a self-signed certificate | `-SkipCertificateCheck` - lab only; in production trust the appliance's certificate instead |
| Login is rejected | Wrong credentials, or the account lacks API access permission; a failed login is reported as `<Login><status>…</status></Login>` - lowercase, no `code`, a different shape than a normal API status | Verify username, password and the account's API access permission |
| `529 Invalid XML request` | An unencoded `&` reached the request body, including one produced by XML escaping that was then sent unencoded | Escape every interpolated value with `ConvertTo-SfosXmlEscaped`; `Invoke-SfosApi` URL-encodes the body itself |
| `510` on a password-related call | Misleading text ("Deleting entity referred by another entity") - in practice the appliance rejected the password value, not a deletion | Read it as a password problem and try a different value |
| `<Status>No. of records Zero.</Status>` | Not an error - the filter matched nothing | Treat as an empty result; `Assert-SfosApiReturnSuccess` already does |

### Status codes

`Assert-SfosApiReturnSuccess` is the only place that decides success.

| Code | Meaning | Handling |
|---|---|---|
| 200, 216 | Applied successfully | success |
| 201, 203, 211-215 | Partially successful | success, with a warning |
| 217, 222 | Undefined in the vendor table; the write does apply | success, with a warning |
| 204-210 | Partially failed | throws |
| 500-599 | Failure (502 name exists, 526 no record, 529 invalid XML, 530 version) | throws |
| anything else | Undefined | throws |

## Common tasks

| Task | Command |
|---|---|
| Connect and store as the default session | `Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential $cred -SkipCertificateCheck` |
| Register a second connection without making it default | `Connect-SfosFirewall -Firewall '192.0.2.20' -Credential $cred2 -Name fw2 -NoDefault` |
| List registered connections | `Get-SfosSession` |
| Disconnect the default session | `Disconnect-SfosFirewall` |
| Disconnect every registered session | `Disconnect-SfosFirewall -All` |

### Multiple firewalls

```powershell
$fw1 = Connect-SfosFirewall -Firewall '192.0.2.10' -Credential $cred1 -Name fw1
$fw2 = Connect-SfosFirewall -Firewall '192.0.2.20' -Credential $cred2 -Name fw2 -NoDefault

Get-SfosIPHost -Session $fw1
Get-SfosSession   # read-only
Disconnect-SfosFirewall -All
```

### Sending a request no domain cmdlet covers

```powershell
[SecureString]$securePw = $cred.Password
$response = Invoke-SfosApi -Firewall '192.0.2.10' -Port 4444 -Username $cred.UserName -Password $securePw -InnerXml '<Get><Zone/></Get>' -SkipCertificateCheck
[xml]$xml = $response.Content
Assert-SfosApiReturnSuccess -Xml $xml -ObjectName 'Zone' -Action 'read' -Target 'Zone'
```

### Uploading a file alongside the request

```powershell
$inner = '<Set operation="add"><FormTemplate><Name>Portal1</Name><Template>portal.html</Template></FormTemplate></Set>'
$response = Invoke-SfosApi -Firewall '192.0.2.10' -Username $cred.UserName -Password $securePw -InnerXml $inner -MultipartFile @{ Template = 'C:\templates\portal.html' } -SkipCertificateCheck
[xml]$xml = $response.Content
Assert-SfosApiReturnSuccess -Xml $xml -ObjectName 'FormTemplate' -Action 'create' -Target 'Portal1'
# -MultipartFile key must equal the referencing XML element name; that element's text is the file's base name
```

Applies to FormTemplate, Certificate, CertificateAuthority, CRL and similar upload operations.

### Reaching the appliance's CLI console

| Note | Detail |
|---|---|
| Accounts | Only `admin` and `support` can open the console; every other account is turned away |
| Password prompt | The console asks for the password again once open; `Connect-SfosCliConsole` answers it automatically |
| Cleanup | Always call `Disconnect-SfosCliConsole`, including on an error path - a session left open stays open on the appliance |
| Reboot risk | The console's main menu includes an entry that reboots or shuts down the appliance with no confirmation prompt; never send an entry you have not verified yourself |
| Stability | Undocumented, firmware-specific web admin path; it can change or stop working on a future update without notice |

```powershell
$cli = Connect-SfosCliConsole -Session 'fw1'
$cli.Banner
Send-SfosCliConsoleInput -CliSession $cli -Text '4'
Send-SfosCliConsoleInput -CliSession $cli -Key 'Enter'
Receive-SfosCliConsoleOutput -CliSession $cli -Until 'console>'
Disconnect-SfosCliConsole -CliSession $cli
```

### Reading a file response

Certificate, CertificateAuthority, CRL and FormTemplate answer `<Get>` with a tar archive instead of XML.

```powershell
$response = Invoke-SfosApi -Session 'fw1' -InnerXml '<Get><CertificateAuthority></CertificateAuthority></Get>'
$archive = ConvertFrom-SfosArchive -Bytes $response.Content
$archive.Entities.Response.CertificateAuthority | Select-Object Name, Type
$archive.Files | Select-Object Name
# a non-ASCII object name can corrupt its tar header - check $archive.Truncated / .TruncatedAfter; .Entities is unaffected either way
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Connect-SfosFirewall` | Opens a connection and stores it for reuse by every module. |
| `Disconnect-SfosFirewall` | Closes one, several, or all stored connections. |
| `Get-SfosSession` | Lists the registered connections. |
| `Invoke-SfosApi` | Sends a raw XML request to the firewall's management API. |
| `Get-SfosApiStatus` | Reads the status code and message out of an API response. |
| `Assert-SfosApiReturnSuccess` | Checks an API response and throws if the request failed. |
| `Resolve-SfosParameters` | Merges explicit connection parameters with the active session; used internally by the domain modules. |
| `ConvertTo-SfosXmlEscaped` | Escapes text for safe use inside the request XML. |
| `ConvertFrom-SfosArchive` | Reads the tar archive returned by Certificate, CertificateAuthority, CRL and FormTemplate instead of XML. |
| `Connect-SfosWebAdmin` | Logs into the web admin interface (Web Admin Console - not the XML API, not the appliance's CLI console) and returns a session context. Undocumented and firmware-bound - see its own help before using it. |
| `Invoke-SfosWebAdminRequest` | Sends one request to the web admin interface's controller. Undocumented and firmware-bound - see its own help before using it. |
| `Invoke-SfosWebAdminRestRequest` | Sends one request to the web admin interface's own REST API, a separate transport used by a handful of screens for reading and writing the same resource. Undocumented and firmware-bound - see its own help before using it. |
| `Connect-SfosCliConsole` | Opens a session on the appliance's own CLI console (reached through the web admin interface's "Console" entry) and returns its context. Undocumented and firmware-bound - see its own help before using it. |
| `Send-SfosCliConsoleInput` | Sends one piece of input - text or a named key - to an open CLI console session. |
| `Receive-SfosCliConsoleOutput` | Collects pending output from an open CLI console session. |
| `Disconnect-SfosCliConsole` | Closes a CLI console session. |

## Requirements

- PowerShell 5.1 or 7.x
- HTTPS access to the firewall's management API (default port 4444)
- A firewall account with API access
- XML API access enabled on the appliance (SYSTEM > Administration > API access)

## License

MIT License - Copyright (c) 2025 Jan Weis

## Links

- [Sophos Firewall API Documentation](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/)
- Part of the [Sophos Firewall PowerShell module suite](../../README.md)
