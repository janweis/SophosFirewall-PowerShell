@{
    RootModule           = 'SophosFirewall.SystemServices.psm1'
    ModuleVersion        = '1.4.3'
    GUID                 = 'ffcaa7e6-5e2d-4e98-978a-86b487ce8d35'
    Author               = 'Jan Weis'
    Description          = 'PowerShell module for managing System Services on Sophos XGS / SFOS 22.0 firewalls via API: QoS (traffic shaping) policies, syslog servers, the system service daemon manager, High Availability, and RED configuration.'

    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    RequiredModules      = @(
        @{
            ModuleName    = 'SophosFirewall.Core'
            ModuleVersion = '1.4.2'
        }
    )

    FunctionsToExport    = @(
        'Disable-SfosHAConfiguration',
        'Disable-SfosREDBetaFirmware',
        'Enable-SfosREDBetaFirmware',
        'Get-SfosHAConfiguration',
        'Get-SfosQoSPolicy',
        'Get-SfosREDBetaFirmware',
        'Get-SfosREDConfiguration',
        'Get-SfosREDDeviceDeauthorizationSettings',
        'Get-SfosREDTLSVersionSettings',
        'Get-SfosSyslogServer',
        'Get-SfosSystemServiceStatus',
        'Initialize-SfosHAConfiguration',
        'New-SfosQoSPolicy',
        'New-SfosSyslogServer',
        'Remove-SfosQoSPolicy',
        'Remove-SfosSyslogServer',
        'Reset-SfosHAConfiguration',
        'Set-SfosQoSPolicy',
        'Set-SfosREDBetaFirmware',
        'Set-SfosREDConfiguration',
        'Set-SfosREDDeviceDeauthorizationSettings',
        'Set-SfosREDTLSVersionSettings',
        'Set-SfosSyslogServer',
        'Set-SfosSystemService'
    )

    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()

    PrivateData          = @{
        PSData = @{
            Tags         = @('Sophos', 'Firewall', 'API', 'XGS', 'SFOS', 'SystemServices', 'QoS', 'TrafficShaping', 'Syslog', 'HA', 'RED')
            LicenseUri   = 'https://github.com/janweis/SophosFirewall-PowerShell/blob/main/Modules/SophosFirewall.SystemServices/LICENSE.txt'
            ProjectUri   = 'https://github.com/janweis/SophosFirewall-PowerShell/tree/main/Modules/SophosFirewall.SystemServices'
            ReleaseNotes = '1.4.3: Enable-SfosREDBetaFirmware and Disable-SfosREDBetaFirmware are new. They switch RED beta firmware on and off through a verb; Set-SfosREDBetaFirmware keeps working unchanged and its help points at the pair. Enabling carries a high confirmation impact, because beta firmware on production RED devices is the riskier direction.'
        }
    }
}
