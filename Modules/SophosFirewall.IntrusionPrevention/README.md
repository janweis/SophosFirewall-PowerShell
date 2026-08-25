# SophosFirewall.IntrusionPrevention

`SophosFirewall.IntrusionPrevention` manages IPS policies and rules, custom IPS signatures, the device-wide IPS switch and signature pack, DoS settings and bypass rules, spoof prevention, and trusted MAC addresses on a Sophos Firewall.

> **Risk:** Enabling spoof prevention for a zone that carries the firewall's own management interface can make the appliance treat its own admin/API traffic as spoofed and drop it, leaving it unreachable over the network with no way to revert the change remotely.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.IntrusionPrevention -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosIPSPolicy | Format-Table Name, Description   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Build a rule for an IPS policy | `$rule = New-SfosIPSPolicyRule -RuleName 'AllTraffic' -Category 'All Categories' -Severity 'All Severity' -Target 'All Target' -Platform 'All Platform'` |
| Create an IPS policy | `New-SfosIPSPolicy -Name 'BranchOfficeIPS' -Description 'One-rule test policy' -Rule $rule` |
| List IPS policies | `Get-SfosIPSPolicy -NameLike 'BranchOfficeIPS'` |
| Update an IPS policy | `Set-SfosIPSPolicy -Name 'BranchOfficeIPS' -Description 'Updated description'` |
| Remove an IPS policy | `Remove-SfosIPSPolicy -Name 'BranchOfficeIPS'` |
| Read device-wide DoS settings | `Get-SfosDoSSettings \| Select-Object SYNFloodSourcePacketRate, SYNFloodDestinationPacketRate` |
| Read spoof prevention settings | `Get-SfosSpoofPrevention` |
| List DoS bypass rules | `Get-SfosDoSBypassRule -ProtocolLike 'TCP'` |

### IPS switch, DoS settings, spoof prevention

```powershell
Get-SfosIPSSwitch
Set-SfosIPSSwitch -Status Disable

Get-SfosDoSSettings | Select-Object SYNFloodSourcePacketRate, SYNFloodDestinationPacketRate
Set-SfosDoSSettings -ICMPFloodSourcePacketRate 121

Get-SfosSpoofPrevention
```

### DoS bypass rules and trusted MAC addresses

```powershell
New-SfosDoSBypassRule -IPFamily IPv4 -SourceIPNetmask '198.51.100.0/24' -DestinationIPNetmask '203.0.113.0/24' -Protocol TCP -SourcePort 2201 -DestinationPort 2202
Get-SfosDoSBypassRule -ProtocolLike 'TCP'

New-SfosTrustedMAC -MACAddress '00:16:76:00:00:01' -IPV4Association Static -IPV4Address '198.51.100.10'
Set-SfosTrustedMAC -MACAddress '00:16:76:00:00:01' -IPV4Address '198.51.100.20'
Remove-SfosTrustedMAC -MACAddress '00:16:76:00:00:01'

Import-SfosTrustedMACList -FilePath 'C:\Lists\TrustedMAC.csv'
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosIPSPolicy` | Retrieves IPS policies. |
| `New-SfosIPSPolicy` | Creates an IPS policy. |
| `Set-SfosIPSPolicy` | Updates an IPS policy. |
| `Remove-SfosIPSPolicy` | Removes an IPS policy. |
| `New-SfosIPSPolicyRule` | Builds a rule for a policy's rule list. |
| `Add-SfosIPSPolicyRule` | Appends a rule to an existing policy's rule list. |
| `Remove-SfosIPSPolicyRule` | Removes a rule from a policy's rule list by index. |
| `Get-SfosIPSCustomSignature` | Retrieves custom IPS signatures. |
| `New-SfosIPSCustomSignature` | Creates a custom IPS signature. |
| `Set-SfosIPSCustomSignature` | Updates a custom IPS signature. |
| `Remove-SfosIPSCustomSignature` | Removes a custom IPS signature. |
| `Get-SfosIPSSwitch` | Reads the device-wide intrusion prevention switch. |
| `Set-SfosIPSSwitch` | Switches the intrusion prevention engine on or off. |
| `Enable-SfosIPSSwitch` | Switches the intrusion prevention engine on. |
| `Disable-SfosIPSSwitch` | Switches the intrusion prevention engine off. |
| `Get-SfosIPSFullSignaturePack` | Reads whether the full IPS signature pack is active. |
| `Set-SfosIPSFullSignaturePack` | Switches between the base and full IPS signature pack. |
| `Get-SfosDoSSettings` | Reads the device-wide DoS flood-protection settings. |
| `Set-SfosDoSSettings` | Updates the device-wide DoS flood-protection settings. |
| `Get-SfosDoSBypassRule` | Retrieves DoS bypass rules. |
| `New-SfosDoSBypassRule` | Creates a DoS bypass rule. |
| `Set-SfosDoSBypassRule` | Updates a DoS bypass rule. |
| `Remove-SfosDoSBypassRule` | Removes a DoS bypass rule. |
| `Get-SfosSpoofPrevention` | Reads the device-wide spoof prevention settings. |
| `Set-SfosSpoofPrevention` | Updates the device-wide spoof prevention settings. |
| `Get-SfosTrustedMAC` | Retrieves trusted MAC address entries. |
| `New-SfosTrustedMAC` | Creates a trusted MAC address entry. |
| `Set-SfosTrustedMAC` | Updates a trusted MAC address entry, optionally renaming the MAC address. |
| `Remove-SfosTrustedMAC` | Removes a trusted MAC address entry. |
| `Export-SfosTrustedMACs` | Exports trusted MAC address entries to a file. |
| `Import-SfosTrustedMACs` | Reads a local CSV/JSON file and creates one trusted MAC entry per row. |
| `Import-SfosTrustedMACList` | Uploads a trusted MAC list file to the firewall for it to import. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `IPSPolicy.RuleList` | Accepts fewer entries than before, including an empty one - sending it removes rules, unlike some other list fields in this suite. | Rely on this when you intend to shrink or clear a policy's rule list; do not send a partial list by accident. |
| `New-SfosIPSPolicyRule` (`-Severity` and other nested fields) | An invalid value inside a rule's nested fields is dropped from the rule rather than rejected by the firewall. | Let `New-SfosIPSPolicyRule` validate these fields locally before the request is sent; do not bypass it. |
| `New-`/`Set-SfosIPSCustomSignature -CustomRule` | No value the firewall accepts was found; implemented to the documented request shape but not confirmed to create or update a signature on this firmware. | Verify against your own firmware before depending on this in production. |
| `Set-SfosIPSFullSignaturePack` | Fails on every attempted value on this firmware. | Expect a thrown error, not a silent no-op; do not rely on this cmdlet succeeding. |
| `Set-SfosSpoofPrevention` main switch `Disable` | Clears every other field of the entity, including the zone lists and `RestrictUnknownIPOnTrustedMAC`. | Capture the current settings with `Get-SfosSpoofPrevention` before disabling, so they can be restored. |
| `Get-SfosDoSBypassRule` filters | Run client-side; the firewall does not narrow the result itself. | Expect every rule to be fetched and filtered locally; do not assume server-side scoping. |
| `Set-SfosDoSBypassRule` / `Remove-SfosDoSBypassRule` | A DoS bypass rule is identified by all six of its fields together, not by the three the documentation marks mandatory for delete - retyping the values, in particular a wildcard netmask, does not match the stored rule. | Pipe the result of `Get-SfosDoSBypassRule` directly into `Set-`/`Remove-SfosDoSBypassRule` instead of retyping the identifying fields. |
| `SourcePort` / `DestinationPort` on a DoS bypass rule | Required for `TCP`/`UDP`; have no effect for `ICMP`/`AllProtocol`. | Omit or ignore both fields for `ICMP`/`AllProtocol` rules. |
| `Get-SfosTrustedMAC -MACAddressLike` | Filters client-side. | Expect every entry to be fetched and filtered locally. |
| `New-`/`Set-SfosTrustedMAC` | Have no `-AssociateIP` parameter, because `Get-SfosTrustedMAC` never returns the field back for verification. | Do not expect to read back or round-trip an `AssociateIP` value. |
| `Import-SfosTrustedMACList` | Requires the uploaded file to be a CSV with the exact header `MAC Address, IP Association, IP Address`; anything else is rejected with a 400 error. Re-uploading the same file is a no-op, not a conflict, and does not duplicate entries. | Match the header exactly; re-running the import safely is fine. |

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
