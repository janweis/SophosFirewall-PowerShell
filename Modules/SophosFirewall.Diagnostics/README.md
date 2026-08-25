# SophosFirewall.Diagnostics

`SophosFirewall.Diagnostics` manages support access, log records, device console commands, the firewall health check and dashboard data on a Sophos Firewall.

> **Risk:** Enabling support access lets Sophos support connect to the firewall without needing the administrator's own credentials, for as long as the chosen duration runs - switch it off explicitly when the work is done.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Diagnostics -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosSupportAccess   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Check support access state | `Get-SfosSupportAccess` |
| Enable support access for a fixed duration | `Set-SfosSupportAccess -ConfigOption Enable -GrantAccessFor '1 day' -Confirm:$false` |
| Disable support access | `Set-SfosSupportAccess -ConfigOption Disable -Confirm:$false` |
| List log categories | `Get-SfosLogCategory` |
| Run a command on the device console | `Invoke-SfosCliConsoleCommand -Command 'show version' -Confirm:$false` |
| Read the firewall health check summary | `Get-SfosHealthCheckSummary` |
| List non-compliant high-severity checks | `Get-SfosHealthCheck -Severity high -Status nonCompliant` |
| Read overall service health | `Get-SfosServiceStatus -Overall` |
| Read a system usage graph | `Get-SfosSystemGraph -Type cpu -Period hourly` |
| Read the dashboard control center summary | `Get-SfosControlCenter` |

### Reading and filtering logs

```powershell
Get-SfosLog -Category firewall -MaxRecords 50
Get-SfosLog -SourceIP '192.0.2.10' -Status 'Deny' -MaxRecords 50
Get-SfosLog -Category firewall -ExcludeSourceIP '192.0.2.10' -MaxRecords 50
Get-SfosLog -AnyIP '192.0.2.10' -DestinationPort '443' -MaxRecords 50

Get-SfosLog -Category firewall -MaxRecords 10          # default table, this module's own column set
Get-SfosLog -Category firewall -MaxRecords 10 -List    # same columns, one field per line

# -LogType matches one raw record field; -Category is the console's own multi-field grouping
Get-SfosLog -Category firewall -Follow -PollIntervalSeconds 15
```

### Capturing a log read for offline filtering

```powershell
Export-SfosLog -Category firewall -MaxRecords 5000 -Path 'C:\Captures\firewall.sfoslog'
Import-SfosLog -Path 'C:\Captures\firewall.sfoslog' -SourceIP '192.0.2.10'

Export-SfosLog -Category firewall -MaxRecords 5000 -Path 'C:\Captures\firewall.sfoslog' -WhatIf
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosSupportAccess` | Reads the current support access state and, while it is on, its remaining duration. |
| `Set-SfosSupportAccess` | Switches support access on or off and sets its duration. |
| `Get-SfosLog` | Reads log records from the web admin console's log viewer, with a category pre-filter, built-in field filters matched on the raw record text before decoding, a client-side `-Since` cutoff, and a `-Follow` mode that streams newly arriving records. |
| `Get-SfosLogCategory` | Lists the log viewer's own categories and the condition each one matches. |
| `Export-SfosLog` | Captures a `Get-SfosLog` read into a file - same category pre-filter, field filters and `-Since` cutoff - so it can be filtered again later without contacting the appliance. |
| `Import-SfosLog` | Reads a file written by `Export-SfosLog` back out, applying the same field filters `Get-SfosLog` offers, with no connection to any firewall. |
| `Invoke-SfosCliConsoleCommand` | Runs one or more commands on the appliance's device console and returns the output of each. |
| `Enter-SfosCliConsole` | Opens an interactive keyboard session on the appliance's device console. |
| `Get-SfosHealthCheck` | Reads the results of the firewall health check, with client-side filters on policy key, module, severity, status, standard and override state. |
| `Get-SfosHealthCheckSummary` | Reads the firewall health check's own compliance counts, in total and broken down by severity. |
| `Set-SfosHealthCheckOverride` | Sets or clears the administrator override on one or more firewall health checks. |
| `Get-SfosServiceStatus` | Reads the running state of the appliance's internal services, or, with `-Overall`, a single summarised health value for the whole appliance. |
| `Get-SfosSystemGraph` | Reads one of the dashboard's system usage graphs (CPU, memory, load average, policy connections, policy data transfer, zone data transfer) for a chosen time range. |
| `Get-SfosControlCenter` | Reads the dashboard's control center summary: uptime, CPU cores, user counts, Security Heartbeat, firewall rule counts, traffic and threat counters, live connections, high availability and Sophos Central state, and RED appliance counts. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Get-SfosLog` / `Get-SfosLogCategory` | Read the web admin console's own log viewer, not the XML API - an undocumented path that can change with a firmware update. | Treat results as best-effort; re-check after a firmware upgrade. |
| `Invoke-SfosCliConsoleCommand` / `Enter-SfosCliConsole` | Reach the appliance's device console, a third access path alongside the XML API and the web admin console; only `admin` and `support` accounts can open it and are asked for their password again as a separate step. | Confirm the account has device console access before scripting against it. |
| `Invoke-SfosCliConsoleCommand` | Runs every command immediately, with no confirmation prompt of its own; the device console's main menu carries an entry that shuts down or restarts the appliance. | Review a command before sending it; use `-WhatIf`. |
| `Get-SfosHealthCheck` / `Get-SfosHealthCheckSummary` / `Set-SfosHealthCheckOverride` | Reach an undocumented JSON REST interface the web admin console itself uses, not the XML API; can change or break with a firmware update. | Treat results as best-effort; re-check after a firmware upgrade. |
| `Set-SfosHealthCheckOverride` | Marks a check compliant regardless of its real evaluated status, which hides a genuine deficiency until the override is cleared. | Review what is being overridden and why before setting one. |
| `Get-SfosServiceStatus` / `Get-SfosSystemGraph` / `Get-SfosControlCenter` | Read the web admin console's own dashboard widgets through the same undocumented interface as the log viewer; there is no XML API equivalent. | Treat results as best-effort; re-check after a firmware upgrade. |
| `Set-SfosSupportAccess -GrantAccessFor` | Only reported by `Get-SfosSupportAccess` while access is switched on; enabling access without passing a duration lands on the firewall's own one-week default, not on any previously used value. | Pass `-GrantAccessFor` explicitly every time you enable access. |
| Support access ID | The access ID the web admin console shows once support access is on (for Sophos support to use) is not exposed by any cmdlet in this module. | Read it from the web admin console if it is needed. |
| `-LogType` vs `-Category` on `Get-SfosLog` | Do not line up one to one: one log type can span several categories, and one category can span several log types. | Use `-LogType` for a known raw type (fastest), `-Category` to reproduce the console's own grouping, both together to narrow one part of a shared type. |
| `Get-SfosLog -MaxRecords` | Counts what survives `-Category`/`-Since` filtering, not what the appliance returned; the cmdlet widens its request automatically up to a ceiling of 50000 and warns if it still comes up short. | Expect a warning instead of a silently short result. |
| `Get-SfosLog -All` | Requests the appliance's own single-request ceiling (50000 records) in one call and warns that the log may hold more if that many come back; cannot combine with `-MaxRecords` or `-Follow`. | Narrow with `-Category`/`-Since` before reaching for `-All`. |
| `Get-SfosLog` built-in field filters (`-LogType`, `-SourceIP`, `-Status`, etc.) | Match on the raw record text before decoding, for speed; fall back to matching decoded records if the raw match unexpectedly finds nothing. | Prefer these over `Where-Object` after the fact on large reads. |
| `Get-SfosLog -Protocol` | Matches the wire value exactly and never translates between name and number - some protocols are logged by name, others by number. | Inspect a few records with `-AsJson` first to learn the wire form on this appliance. |
| `Get-SfosLog -Text` | Matches only inside field values, never inside field names - `-Text 'port'` does not match every record that merely has a port field. | Use `-Text` for genuine value searches; use a named field filter for a specific field. |
| `Get-SfosLog -Exclude*` filters | Never drop a record that does not carry the inspected field at all. | Do not expect `-ExcludeMessageLike` to remove records with no `message` field. |
| `Get-SfosLog -AnyIP` / `-AnyPort` | Match either side of a connection at once (source or destination). | Use `-SourceIP`/`-DestinationIP` or `-SourcePort`/`-DestinationPort` to pin down one side only. |
| `Get-SfosLog` default table view | Sized to the record's own log category, reproducing the console's own column layout; `Firewall` is this module's own nine-column choice, not the console's. | Use `-List` or `-AsJson` when a specific field is needed regardless of the view. |
| Wide category views (`Firewall`, `SSL/TLS inspection`) | Wrap or truncate in a narrow console window. | Use `-List` or `Select-Object` there instead. |
| `Get-SfosLog -Follow` | Polls at `-PollIntervalSeconds` (default 30) - there is no push channel; a poll that cannot bridge the gap to the last shown record warns instead of silently skipping records. | Lower `-PollIntervalSeconds` if the warning appears often. |
| `Export-SfosLog` / `Import-SfosLog` | The exported file already carries whatever category, `-Since` cutoff and field filters were applied at capture time; `-Category`, `-Since`, `-MaxRecords` and `-All` are not available on `Import-SfosLog`. | Capture broadly if a wider filter may be needed later; re-run `Export-SfosLog` to widen. |
| `Export-SfosLog` | Refuses to overwrite an existing file without `-Force`; `-WhatIf` still reads the records from the appliance but never writes the file. | Pass `-Force` deliberately when overwriting a previous capture. |
| Log record paging | Paging with `offset` becomes unreliable past a few hundred records and silently repeats an earlier page; this module never pages with `offset`. | Reach depth with a larger `-MaxRecords`/`-All`, never by paging yourself. |
| Log record depth | A single request's `limit` reaches far past the 200-record page size documented as the default, up to the appliance's own ceiling of 50000. | Do not assume 200 is the practical limit per call. |
| "Nothing more" signal | The appliance signals it only by returning fewer records than requested; a full-size response can still mean there is more. | Do not treat a full response as proof the log is exhausted. |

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
