@{
    RootModule           = 'SophosFirewall.Firewall.psm1'
    ModuleVersion        = '1.4.2'
    GUID                 = 'fe5a57d4-bdc0-4fce-958d-72bd4c9a77e9'
    Author               = 'Jan Weis'
    Description          = 'PowerShell module for managing firewall rules, rule groups, NAT rules and SSL/TLS inspection on Sophos XGS / SFOS 22.0 firewalls via API.'

    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    RequiredModules      = @(
        @{
            ModuleName    = 'SophosFirewall.Core'
            ModuleVersion = '1.4.2'
        }
    )

    FunctionsToExport    = @(
        'Get-SfosFirewallRule',
        'New-SfosFirewallRule',
        'Set-SfosFirewallRule',
        'Remove-SfosFirewallRule',
        'New-SfosFirewallRuleNetworkPolicy',
        'New-SfosFirewallRuleUserPolicy',
        'New-SfosFirewallRuleHTTPBasedPolicy',
        'Get-SfosFirewallRuleGroup',
        'New-SfosFirewallRuleGroup',
        'Set-SfosFirewallRuleGroup',
        'Remove-SfosFirewallRuleGroup',
        'Add-SfosFirewallRuleGroupMember',
        'Remove-SfosFirewallRuleGroupMember',
        'Get-SfosNATRule',
        'New-SfosNATRule',
        'Set-SfosNATRule',
        'Remove-SfosNATRule',
        'Get-SfosSSLTLSInspectionRule',
        'New-SfosSSLTLSInspectionRule',
        'Set-SfosSSLTLSInspectionRule',
        'Remove-SfosSSLTLSInspectionRule',
        'Get-SfosSSLTLSInspectionSettings',
        'Set-SfosSSLTLSInspectionSettings'
    )

    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    PrivateData          = @{
        PSData = @{
            Tags         = @('Sophos', 'Firewall', 'API', 'XGS', 'SFOS', 'NAT', 'TLS', 'Security')
            LicenseUri   = 'https://github.com/janweis/SophosFirewall-PowerShell/blob/main/Modules/SophosFirewall.Firewall/LICENSE.txt'
            ProjectUri   = 'https://github.com/janweis/SophosFirewall-PowerShell/tree/main/Modules/SophosFirewall.Firewall'
            ReleaseNotes = '1.4.2: New-SfosFirewallRule and Set-SfosFirewallRule now cover the user and HTTP-based policy types, which were previously refused, and expose the exclusion lists of network and user policies. New-SfosFirewallRuleUserPolicy and New-SfosFirewallRuleHTTPBasedPolicy build the matching policy objects. A user rule sent without identity matching is turned into a network rule by the firewall while success is reported, so both write cmdlets refuse that combination. An HTTP-based rule requires the hosted address to name an interface and at least one access path; without both the firewall rejects the request without saying which field is missing.'
        }
    }
}
