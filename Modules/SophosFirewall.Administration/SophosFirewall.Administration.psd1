@{
    RootModule           = 'SophosFirewall.Administration.psm1'
    ModuleVersion        = '1.4.1'
    GUID                 = 'ee6ef0e0-5bdf-4032-a8c8-70e5dfa72200'
    Author               = 'Jan Weis'
    Description          = 'PowerShell module for managing System > Administration settings on Sophos XGS / SFOS 22.0 firewalls via API: mail server notification settings, SNMP agent configuration, system date/time, SNMP communities, SNMPv3 users, customizable end-user messages, appliance service access, admin settings (hostname, web admin, login security, admin and User account password complexity, login disclaimer, factory reset), Local Service ACL rules, and restart/shutdown of the appliance through the web admin console.'

    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    RequiredModules      = @(
        @{
            ModuleName    = 'SophosFirewall.Core'
            ModuleVersion = '1.4.1'
        }
    )

    FunctionsToExport    = @(
        'Add-SfosAPIAccessAllowedHost',
        'Disable-SfosAPIAccess',
        'Enable-SfosAPIAccess',
        'Get-SfosAdminSettings',
        'Get-SfosAPIAccess',
        'Get-SfosApplianceAccess',
        'Get-SfosApplianceInfo',
        'Get-SfosHostname',
        'Get-SfosLocalServiceACL',
        'Get-SfosMessages',
        'Get-SfosNetFlowConfiguration',
        'Set-SfosNetFlowConfiguration',
        'Set-SfosAdminPassword',
        'Get-SfosNotification',
        'Get-SfosSNMPAgentConfiguration',
        'Get-SfosSNMPCommunity',
        'Get-SfosSNMPv3User',
        'Get-SfosTime',
        'New-SfosLocalServiceACL',
        'New-SfosSNMPCommunity',
        'New-SfosSNMPv3User',
        'Remove-SfosAPIAccessAllowedHost',
        'Remove-SfosLocalServiceACL',
        'Remove-SfosSNMPCommunity',
        'Remove-SfosSNMPv3User',
        'Reset-SfosToFactoryDefaults',
        'Restart-SfosFirewall',
        'Set-SfosAdminPasswordComplexity',
        'Set-SfosApplianceAccess',
        'Set-SfosHostname',
        'Set-SfosLocalServiceACL',
        'Set-SfosLoginDisclaimer',
        'Set-SfosLoginSecurity',
        'Set-SfosMessages',
        'Send-SfosNotificationTestMail',
        'Set-SfosNotification',
        'Set-SfosSNMPAgentConfiguration',
        'Set-SfosSNMPCommunity',
        'Set-SfosSNMPv3User',
        'Set-SfosTime',
        'Set-SfosWebAdminSettings',
        'Stop-SfosFirewall'
    )

    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    PrivateData          = @{
        PSData = @{
            Tags         = @('Sophos', 'Firewall', 'API', 'XGS', 'SFOS', 'Administration', 'Notification', 'SNMP', 'Time', 'ApplianceAccess', 'AdminSettings')
            LicenseUri   = 'https://github.com/janweis/SophosFirewall-PowerShell/blob/main/Modules/SophosFirewall.Administration/LICENSE.txt'
            ProjectUri   = 'https://github.com/janweis/SophosFirewall-PowerShell/tree/main/Modules/SophosFirewall.Administration'
            ReleaseNotes = '1.4.1: Adds Get-SfosHostname, the counterpart to the existing Set-SfosHostname, and Get-SfosApplianceInfo, which reports the appliance''s model, serial number and firmware version alongside its host name and the version attributes carried on every XML API response. The model, serial number and firmware version come from the web admin interface, since the XML API has no operation that returns them; that part is undocumented and can change on a firmware update. Also carries forward the 1.4.0 content: Restart-SfosFirewall and Stop-SfosFirewall, reaching the appliance through the web admin console because the XML API offers no restart or shutdown operation, with the -AcceptLoginDisclaimer switch matching SophosFirewall.Core - where the appliance has a login disclaimer configured, these cmdlets report the disclaimer text and require the switch to proceed, instead of failing with an unrelated error.'
        }
    }
}
