@{
    RootModule           = 'SophosFirewall.Core.psm1'
    ModuleVersion        = '1.4.2'
    GUID                 = 'cf0350d0-30af-4cd9-ae9e-8eb43356718d'
    Author               = 'Jan Weis'
    Description          = 'Core helper functions for Sophos Firewall API modules. Provides session management, API communication, XML escaping, and response validation.'
    
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    
    FunctionsToExport    = @(
        'Connect-SfosFirewall',
        'Disconnect-SfosFirewall',
        'Get-SfosSession',
        'Invoke-SfosApi',
        'Get-SfosApiStatus',
        'Assert-SfosApiReturnSuccess',
        'Resolve-SfosParameters',
        'ConvertTo-SfosXmlEscaped',
        'ConvertFrom-SfosArchive',
        'Connect-SfosWebAdmin',
        'Invoke-SfosWebAdminRequest',
        'Invoke-SfosWebAdminRestRequest',
        'Connect-SfosCliConsole',
        'Send-SfosCliConsoleInput',
        'Receive-SfosCliConsoleOutput',
        'Disconnect-SfosCliConsole'
    )
    
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    
    PrivateData          = @{
        PSData = @{
            Tags         = @('Sophos', 'Firewall', 'XGS', 'SFOS', 'API', 'Core', 'Helper')
            LicenseUri   = 'https://github.com/janweis/SophosFirewall-PowerShell/blob/main/Modules/SophosFirewall.Core/LICENSE.txt'
            ProjectUri   = 'https://github.com/janweis/SophosFirewall-PowerShell/tree/main/Modules/SophosFirewall.Core'
            ReleaseNotes = '1.4.1: Adds the JSON REST interface of the web admin console as a third way to reach the appliance. Invoke-SfosWebAdminRestRequest carries GET and PATCH requests against the interface that newer console screens use; like the other web admin paths it is undocumented and firmware-dependent. Connect-SfosWebAdmin now captures the access token this interface needs, so it also works under Windows PowerShell 5.1. Invoke-SfosWebAdminRequest gains -AjaxRequest and -RequestObject for console screens that answer only requests marked as ajax, or that select their fields through a request object, and -Operation for the handful of screens that dispatch on a separate operation code within one generic mode. Fixed: under Windows PowerShell 5.1 the first request of a fresh session could fail with a closed-connection error wherever -SkipCertificateCheck was used; the certificate bypass is now a compiled callback, so every web-admin-based function works in a fresh 5.1 process. A login the appliance has discarded is reported clearly instead of returning empty data.'
        }
    }
}

