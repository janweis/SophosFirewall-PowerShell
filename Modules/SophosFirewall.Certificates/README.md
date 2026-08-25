# SophosFirewall.Certificates

`SophosFirewall.Certificates` manages the certificates, certificate authorities and certificate revocation lists stored on a Sophos Firewall.

> **Risk:** Replacing or removing a certificate can interrupt any service that uses it.

## Install from the PowerShell Gallery

```powershell
Install-Module SophosFirewall.Certificates -Repository PSGallery -Scope CurrentUser   # SophosFirewall.Core comes with it
```

## Run this first

```powershell
Connect-SfosFirewall -Firewall '192.0.2.10' -Port 4444 -Credential (Get-Credential) -SkipCertificateCheck   # lab only

Get-SfosCertificate   # read-only
```

Fails? -> [Setup and troubleshooting](../SophosFirewall.Core/README.md#setup-and-troubleshooting)

## Common tasks

| Task | Command |
|---|---|
| Upload a certificate and key separately | `New-SfosCertificate -Name 'PortalCert' -CertificateFilePath 'C:\pki\portal.pem' -PrivateKeyFilePath 'C:\pki\portal.key'` |
| Read stored certificates | `Get-SfosCertificate` |
| Read certificate authorities matching a name | `Get-SfosCertificateAuthority -NameLike 'GlobalSign'` |
| Read certificate revocation lists | `Get-SfosCRL` |
| Export a certificate's files to disk | `Export-SfosCertificate -Name 'PortalCert' -Path 'C:\pki\export'` |

### Upload a PKCS#12 bundle

```powershell
$pfxPassword = Read-Host -AsSecureString
New-SfosCertificate -Name 'PortalCert' -PfxFilePath 'C:\pki\portal.pfx' -PfxPassword $pfxPassword
```

## Cmdlets

| Cmdlet | Purpose |
|---|---|
| `Get-SfosCertificate` | Reads stored certificates. |
| `New-SfosCertificate` | Uploads a certificate, as PKCS#12 or as certificate plus key. |
| `Set-SfosCertificate` | Replaces the material of a stored certificate. |
| `Remove-SfosCertificate` | Removes a certificate. |
| `Export-SfosCertificate` | Writes a stored certificate's files to a local directory. |
| `Get-SfosCertificateAuthority` | Reads certificate authorities. |
| `New-SfosCertificateAuthority` | Uploads a certificate authority. |
| `Set-SfosCertificateAuthority` | Replaces the material of a certificate authority. |
| `Remove-SfosCertificateAuthority` | Removes a certificate authority. |
| `Export-SfosCertificateAuthority` | Writes a certificate authority's files to a local directory. |
| `Get-SfosCRL` | Reads certificate revocation lists. |

## Gotchas

| Cmdlet / field | Behaviour | Do this |
|---|---|---|
| `Get-SfosCertificate` \| `Get-SfosCertificateAuthority` \| `Get-SfosCRL` | The appliance answers with an archive of files plus a manifest, not XML like the rest of the suite. | Nothing needed for normal use; the module builds objects from the manifest automatically. |
| `Export-SfosCertificate` / `Export-SfosCertificateAuthority` | Singular, unlike the CSV bulk exports elsewhere in the suite. | Expect one call per named object, not a CSV of many. |
| Revocation lists are read-only here | There is no `New-`, `Set-` or `Remove-` cmdlet for them - every upload shape tried against the appliance is refused with `500`. | Read revocation lists with `Get-SfosCRL`; upload, replace or remove them in the web admin console. |
| Generating a certificate authority on the appliance | Not wrapped - a valid request answers `200` without storing anything. | Generate certificate authorities through the web admin console, not this module. |
| `Export-SfosCertificate` / `Export-SfosCertificateAuthority` | The exported file differs byte for byte from the uploaded one - the appliance converts DER input to PEM and re-encodes PKCS#8 private keys to PKCS#1. | Compare key material, not file bytes, when verifying an export. |
| `Get-SfosCertificateAuthority` without `-NameLike` | Authority names containing non-ASCII characters are encoded twice in the archive header, which desynchronises the archive from that entry on; a warning names where it breaks. | Filter with `-NameLike` to avoid the affected entries. |
| `New-SfosCertificate -Name` / `New-SfosCertificateAuthority -Name` | Vendor documentation gives 50 characters on the add page and 60 on the delete page for the same field. | Keep names to 50 characters or fewer. |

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
