#requires -Version 5.1
#requires -Modules Pester

<#
.SYNOPSIS
    Unit tests for SophosFirewall.Administration module.

.DESCRIPTION
    Tests cmdlet structure and, above all, the XML actually sent to the firewall.
    Invoke-SfosApi is always mocked; no test touches a real firewall.

    Coverage: module loading/manifest agreement and existence of all 46 exported
    functions; New-SfosSNMPCommunity XML generation; New-SfosLocalServiceACL XML
    generation; the Name/Location/ContactPerson mandatory-field guard on
    Set-SfosSNMPAgentConfiguration; the partial (single-field) update shape of
    Set-SfosMessages; Get-/Set-SfosNetFlowConfiguration (parallel-array parsing,
    read-modify-write, the single repeating <Server> wrapper, clearing the list,
    the array-length guard); Set-SfosAdminPassword XML generation and its error
    path; Enable-/Disable-SfosLoginDisclaimer delegating to Set-SfosLoginDisclaimer
    with the correct toggle value; the shared status-parsing error paths (5xx throws, login failure throws,
    "No. of records Zero." yields @()); the -Session parameter against a
    named, non-default session; Restart-SfosFirewall/Stop-SfosFirewall (web
    admin console mode 193 with the reboot flag - Connect-SfosWebAdmin/Invoke-SfosWebAdminRequest
    mocked, connection-drop-as-success, loginstylesheet-as-error); and
    Get-/Set-SfosUserPasswordComplexity (web admin console read/write, the
    number-to-Enable/Disable translation, the read-modify-write that keeps every
    requirement the caller did not pass, and the status field as the only failure signal).

.NOTES
    Minimum supported PowerShell version: 5.1

    Under Windows PowerShell 5.1 restrict $env:PSModulePath in a child process before
    importing Pester (PowerShell 7's module folders otherwise collide with Pester 6
    type data), then Invoke-Pester on this file.
#>

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$script:ModulePath = Join-Path $ProjectRoot 'Modules\SophosFirewall.Administration\SophosFirewall.Administration.psd1'
$CoreModulePath = Join-Path $ProjectRoot 'Modules\SophosFirewall.Core\SophosFirewall.Core.psd1'

if (-not (Test-Path $script:ModulePath)) {
    Write-Error "Module manifest not found: $script:ModulePath"
    exit 1
}

Import-Module $CoreModulePath -Force
Import-Module $script:ModulePath -Force

Describe 'Module Loading' {
    It 'SophosFirewall.Administration module should load' {
        Get-Module SophosFirewall.Administration | Should -Not -BeNullOrEmpty
    }

    It 'SophosFirewall.Core dependency should load' {
        Get-Module SophosFirewall.Core | Should -Not -BeNullOrEmpty
    }

    It 'Manifest FunctionsToExport should match the functions the loaded module actually exports, with no duplicates' {
        $modulesDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'Modules'
        $manifestPath = Join-Path $modulesDir 'SophosFirewall.Administration\SophosFirewall.Administration.psd1'

        $originalModulePath = $env:PSModulePath
        $env:PSModulePath = "$modulesDir;$originalModulePath"
        try {
            $manifest = Test-ModuleManifest -Path $manifestPath -ErrorAction Stop
        }
        finally {
            $env:PSModulePath = $originalModulePath
        }

        $manifestFunctions = @($manifest.ExportedFunctions.Keys)
        $moduleFunctions = @((Get-Module SophosFirewall.Administration).ExportedFunctions.Keys)

        @($manifestFunctions | Group-Object | Where-Object Count -GT 1) | Should -BeNullOrEmpty
        @($manifestFunctions | Sort-Object) | Should -Be @($moduleFunctions | Sort-Object)
    }

    It 'Every exported function name follows the Verb-Sfos-Entity naming scheme' {
        $moduleFunctions = @((Get-Module SophosFirewall.Administration).ExportedFunctions.Keys)
        foreach ($name in $moduleFunctions) {
            $name | Should -Match '^[A-Z][a-zA-Z]*-Sfos[A-Z]' -Because "$name should follow the Verb-Sfos naming scheme"
        }
    }

    It 'Every documented function exists' {
        $expected = @(
            'Add-SfosAPIAccessAllowedHost', 'Disable-SfosAPIAccess', 'Disable-SfosLoginDisclaimer',
            'Enable-SfosAPIAccess', 'Enable-SfosLoginDisclaimer',
            'Get-SfosAdminSettings', 'Get-SfosAPIAccess', 'Get-SfosApplianceAccess',
            'Get-SfosApplianceInfo', 'Get-SfosHostname', 'Get-SfosLocalServiceACL',
            'Get-SfosMessages', 'Get-SfosNetFlowConfiguration', 'Get-SfosNotification',
            'Get-SfosSNMPAgentConfiguration',
            'Get-SfosSNMPCommunity', 'Get-SfosSNMPv3User', 'Get-SfosTime',
            'Get-SfosUserPasswordComplexity',
            'New-SfosLocalServiceACL', 'New-SfosSNMPCommunity', 'New-SfosSNMPv3User',
            'Remove-SfosAPIAccessAllowedHost', 'Remove-SfosLocalServiceACL', 'Remove-SfosSNMPCommunity',
            'Remove-SfosSNMPv3User', 'Reset-SfosToFactoryDefaults',
            'Restart-SfosFirewall',
            'Send-SfosNotificationTestMail',
            'Set-SfosAdminPassword',
            'Set-SfosAdminPasswordComplexity', 'Set-SfosApplianceAccess',
            'Set-SfosHostname', 'Set-SfosLocalServiceACL',
            'Set-SfosLoginDisclaimer', 'Set-SfosLoginSecurity', 'Set-SfosMessages',
            'Set-SfosNetFlowConfiguration', 'Set-SfosNotification',
            'Set-SfosSNMPAgentConfiguration', 'Set-SfosSNMPCommunity',
            'Set-SfosSNMPv3User', 'Set-SfosTime', 'Set-SfosUserPasswordComplexity',
            'Set-SfosWebAdminSettings',
            'Stop-SfosFirewall'
        )
        foreach ($name in $expected) {
            Get-Command $name -Module SophosFirewall.Administration -ErrorAction SilentlyContinue |
                Should -Not -BeNullOrEmpty -Because "$name should be exported"
        }
    }
}

Describe 'New-SfosSNMPCommunity - XML generation' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    BeforeEach {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><SNMPCommunity><Status code="200">Configuration applied successfully.</Status></SNMPCommunity></Response>' }
        }
    }

    It 'sends an add operation carrying the community name and string' {
        New-SfosSNMPCommunity -Name 'monitoring-ro' -CommunityString (ConvertTo-SecureString 'p4ssStr1ng' -AsPlainText -Force) -AuthorizedHostIpv4 '10.0.0.5' -AcceptQueries True @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="add">' -and
            $InnerXml -match '<SNMPCommunity>' -and
            $InnerXml -match '<Name>monitoring-ro</Name>' -and
            $InnerXml -match 'p4ssStr1ng'
        }
    }
}

Describe 'New-SfosLocalServiceACL - XML generation' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    BeforeEach {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><LocalServiceACL><Status code="200">Configuration applied successfully.</Status></LocalServiceACL></Response>' }
        }
    }

    It 'sends an add operation carrying the rule name and service' {
        New-SfosLocalServiceACL -RuleName 'AllowLANHttps' -Service HTTPS -SourceZone 'LAN' -Action accept @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="add">' -and
            $InnerXml -match '<LocalServiceACL>' -and
            $InnerXml -match '<RuleName>AllowLANHttps</RuleName>' -and
            $InnerXml -match '<Services><Service>HTTPS</Service></Services>' -and
            $InnerXml -match '<SourceZone>LAN</SourceZone>' -and
            $InnerXml -match '<Action>accept</Action>'
        }
    }

    It 'throws client-side when no -Service is supplied' {
        { New-SfosLocalServiceACL -RuleName 'NoService' -Service @() @conn -Confirm:$false } |
            Should -Throw '*empty array*'
    }
}

Describe 'Set-SfosSNMPAgentConfiguration - mandatory fields' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    BeforeEach {
        # The Set does a read-modify-write; the Get returns the appliance's empty-stored
        # Name/Location/ContactPerson, and the Set answers success.
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            if ($InnerXml -match '<Get>') {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><SNMPAgentConfiguration transactionid=""><Location></Location><Name></Name><ContactPerson></ContactPerson><Description></Description><EnableAgent>false</EnableAgent><AgentPort>161</AgentPort><ManagerPort>162</ManagerPort></SNMPAgentConfiguration></Response>' }
            }
            else {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><SNMPAgentConfiguration><Status code="200">Configuration applied successfully.</Status></SNMPAgentConfiguration></Response>' }
            }
        }
    }

    It 'throws when Name/Location/ContactPerson are not all supplied (firmware answers 400)' {
        { Set-SfosSNMPAgentConfiguration -Name 'agent-only' @conn -Confirm:$false } |
            Should -Throw '*Name, Location and ContactPerson*'

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter { $InnerXml -match '<Set' } -Times 0 -Exactly
    }

    It 'sends the update when all three mandatory fields are supplied' {
        Set-SfosSNMPAgentConfiguration -Name 'lab-agent' -Location 'Rack 4' -ContactPerson 'ops' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<Name>lab-agent</Name>' -and
            $InnerXml -match '<Location>Rack 4</Location>' -and
            $InnerXml -match '<ContactPerson>ops</ContactPerson>'
        }
    }
}

Describe 'Set-SfosMessages - partial (single-field) update' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    It 'sends only the bound field, not the whole message set' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><Messages><Status code="200">Configuration applied successfully.</Status></Messages></Response>' }
        }

        Set-SfosMessages -DefaultSMS 'Your code is %code%' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter {
            $InnerXml -match '<DefaultSMS>Your code is %code%</DefaultSMS>' -and
            $InnerXml -notmatch '<SXLRejection>'
        }
    }
}

Describe 'Get-/Set-SfosNetFlowConfiguration' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    It 'Get-SfosNetFlowConfiguration exists with the documented parameters' {
        $cmd = Get-Command Get-SfosNetFlowConfiguration -Module SophosFirewall.Administration
        $cmd | Should -Not -BeNullOrEmpty
        $cmd.Parameters.Keys | Should -Contain 'AsXml'
        $cmd.Parameters.Keys | Should -Contain 'Session'
    }

    It 'Set-SfosNetFlowConfiguration exists with the documented parameters' {
        $cmd = Get-Command Set-SfosNetFlowConfiguration -Module SophosFirewall.Administration
        $cmd | Should -Not -BeNullOrEmpty
        $cmd.Parameters.Keys | Should -Contain 'ServerName'
        $cmd.Parameters.Keys | Should -Contain 'NetflowServer'
        $cmd.Parameters.Keys | Should -Contain 'NetflowServerPort'
        $cmd.Parameters['ServerName'].ParameterType | Should -Be ([string[]])
        $cmd.Parameters['NetflowServerPort'].ParameterType | Should -Be ([int[]])
    }

    It 'Get-* returns an empty array when no NetFlowConfiguration server is present' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration transactionid=""><Status code="200">Configuration applied successfully.</Status></NetFlowConfiguration></Response>' }
        }

        $result = @(Get-SfosNetFlowConfiguration @conn)
        $result.Count | Should -Be 0
    }

    It 'Get-* parses a single <Server> wrapper with two parallel sets of fields into two objects' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration transactionid=""><Server><ServerName>A</ServerName><ServerName>B</ServerName><NetflowServer>192.0.2.10</NetflowServer><NetflowServer>192.0.2.11</NetflowServer><NetflowServerPort>2055</NetflowServerPort><NetflowServerPort>2056</NetflowServerPort></Server></NetFlowConfiguration></Response>' }
        }

        $result = @(Get-SfosNetFlowConfiguration @conn)
        $result.Count | Should -Be 2
        $result[0].ServerName | Should -Be 'A'
        $result[0].NetflowServer | Should -Be '192.0.2.10'
        $result[0].NetflowServerPort | Should -Be '2055'
        $result[1].ServerName | Should -Be 'B'
        $result[1].NetflowServer | Should -Be '192.0.2.11'
        $result[1].NetflowServerPort | Should -Be '2056'
    }

    It 'Set-* sends exactly one <Server> wrapper with the fields repeated in parallel' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            if ($InnerXml -match '<Get>') {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration transactionid=""><Status code="200">Configuration applied successfully.</Status></NetFlowConfiguration></Response>' }
            }
            else {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration><Status code="200">Configuration applied successfully.</Status></NetFlowConfiguration></Response>' }
            }
        }

        Set-SfosNetFlowConfiguration -ServerName 'Collector1', 'Collector2' -NetflowServer '10.0.0.50', '10.0.0.51' -NetflowServerPort 2055, 2056 @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            ([regex]::Matches($InnerXml, '<Server>').Count -eq 1) -and
            $InnerXml -match '<ServerName>Collector1</ServerName><ServerName>Collector2</ServerName>' -and
            $InnerXml -match '<NetflowServer>10\.0\.0\.50</NetflowServer><NetflowServer>10\.0\.0\.51</NetflowServer>' -and
            $InnerXml -match '<NetflowServerPort>2055</NetflowServerPort><NetflowServerPort>2056</NetflowServerPort>'
        }
    }

    It 'Set-* with only -NetflowServerPort keeps the names and addresses from the current configuration' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            if ($InnerXml -match '<Get>') {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration transactionid=""><Server><ServerName>Collector1</ServerName><NetflowServer>10.0.0.50</NetflowServer><NetflowServerPort>2055</NetflowServerPort></Server></NetFlowConfiguration></Response>' }
            }
            else {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration><Status code="200">Configuration applied successfully.</Status></NetFlowConfiguration></Response>' }
            }
        }

        Set-SfosNetFlowConfiguration -NetflowServerPort 2099 @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<ServerName>Collector1</ServerName>' -and
            $InnerXml -match '<NetflowServer>10\.0\.0\.50</NetflowServer>' -and
            $InnerXml -match '<NetflowServerPort>2099</NetflowServerPort>'
        }
    }

    It 'Set-* with all three arrays empty clears the server list' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            if ($InnerXml -match '<Get>') {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration transactionid=""><Server><ServerName>Collector1</ServerName><NetflowServer>10.0.0.50</NetflowServer><NetflowServerPort>2055</NetflowServerPort></Server></NetFlowConfiguration></Response>' }
            }
            else {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration><Status code="200">Configuration applied successfully.</Status></NetFlowConfiguration></Response>' }
            }
        }

        Set-SfosNetFlowConfiguration -ServerName @() -NetflowServer @() -NetflowServerPort @() @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<NetFlowConfiguration>' -and
            $InnerXml -notmatch '<Server>'
        }
    }

    It 'throws an entity-naming error when the three arrays have different lengths' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><NetFlowConfiguration transactionid=""><Status code="200">Configuration applied successfully.</Status></NetFlowConfiguration></Response>' }
        }

        { Set-SfosNetFlowConfiguration -ServerName 'Collector1', 'Collector2' -NetflowServer '10.0.0.50' -NetflowServerPort 2055 @conn -Confirm:$false } |
            Should -Throw '*NetFlowConfiguration*'

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter { $InnerXml -match '<Set' } -Times 0 -Exactly
    }
}

Describe 'Set-SfosAdminPassword' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
        $currentPw = ConvertTo-SecureString 'current-placeholder-pw' -AsPlainText -Force
        $newPw = ConvertTo-SecureString 'new-placeholder-pw' -AsPlainText -Force
    }

    It 'exists with -CurrentPassword and -NewPassword as mandatory SecureString parameters' {
        $cmd = Get-Command Set-SfosAdminPassword -Module SophosFirewall.Administration
        $cmd | Should -Not -BeNullOrEmpty

        $cmd.Parameters['CurrentPassword'].ParameterType | Should -Be ([SecureString])
        $cmd.Parameters['CurrentPassword'].Attributes.Mandatory | Should -Contain $true

        $cmd.Parameters['NewPassword'].ParameterType | Should -Be ([SecureString])
        $cmd.Parameters['NewPassword'].Attributes.Mandatory | Should -Contain $true
    }

    It 'has no functional parameter besides CurrentPassword and NewPassword (no account-name parameter)' {
        $cmd = Get-Command Set-SfosAdminPassword -Module SophosFirewall.Administration
        $connectionAndCommonParams = @(
            'Firewall', 'Port', 'Username', 'Password', 'SkipCertificateCheck', 'Session',
            'Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction',
            'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable',
            'OutBuffer', 'PipelineVariable', 'WhatIf', 'Confirm', 'ProgressAction'
        )
        $functionalParams = $cmd.Parameters.Keys | Where-Object { $_ -notin $connectionAndCommonParams }
        ($functionalParams | Sort-Object) | Should -Be @('CurrentPassword', 'NewPassword')
    }

    It 'sends an update operation carrying both passwords' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><AdminPassword><Status code="200">Configuration applied successfully.</Status></AdminPassword></Response>' }
        }

        Set-SfosAdminPassword -CurrentPassword $currentPw -NewPassword $newPw @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<AdminPassword>' -and
            $InnerXml -match '<CurrentPassword>current-placeholder-pw</CurrentPassword>' -and
            $InnerXml -match '<NewPassword>new-placeholder-pw</NewPassword>'
        }
    }

    It 'throws on a 510 status under /Response/AdminPassword/Status rather than reporting success' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><AdminPassword><Status code="510">Operation failed. Deleting entity referred by another entity</Status></AdminPassword></Response>' }
        }

        { Set-SfosAdminPassword -CurrentPassword $currentPw -NewPassword $newPw @conn -Confirm:$false } |
            Should -Throw '*510*'
    }
}

Describe 'Enable-SfosLoginDisclaimer / Disable-SfosLoginDisclaimer' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    It 'Enable-SfosLoginDisclaimer sends LoginDisclaimer Enable through Set-SfosLoginDisclaimer' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><LoginDisclaimer><Status code="200">Configuration applied successfully.</Status></LoginDisclaimer></Response>' }
        }

        Enable-SfosLoginDisclaimer @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<LoginDisclaimer>Enable</LoginDisclaimer>'
        }
    }

    It 'Disable-SfosLoginDisclaimer sends LoginDisclaimer Disable through Set-SfosLoginDisclaimer' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><LoginDisclaimer><Status code="200">Configuration applied successfully.</Status></LoginDisclaimer></Response>' }
        }

        Disable-SfosLoginDisclaimer @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<LoginDisclaimer>Disable</LoginDisclaimer>'
        }
    }

    It 'Disable-SfosLoginDisclaimer has ConfirmImpact High, Enable-SfosLoginDisclaimer does not' {
        $enableCmd = Get-Command Enable-SfosLoginDisclaimer -Module SophosFirewall.Administration
        $disableCmd = Get-Command Disable-SfosLoginDisclaimer -Module SophosFirewall.Administration

        $disableAttr = $disableCmd.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] }
        $enableAttr = $enableCmd.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] }

        $disableAttr.ConfirmImpact | Should -Be 'High'
        $enableAttr.ConfirmImpact | Should -Not -Be 'High'
    }
}

Describe 'Restart-SfosFirewall / Stop-SfosFirewall' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
        $webAdminSession = [PSCustomObject]@{
            BaseUri              = 'https://fw.example.test:4444'
            WebSession            = $null
            Csrf                 = 'token'
            SkipCertificateCheck = $false
        }
    }

    BeforeEach {
        Mock -CommandName Connect-SfosWebAdmin -ModuleName SophosFirewall.Administration -MockWith {
            $webAdminSession
        }
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ status = 200 }
        }
    }

    It 'both cmdlets exist and are exported' {
        Get-Command Restart-SfosFirewall -Module SophosFirewall.Administration | Should -Not -BeNullOrEmpty
        Get-Command Stop-SfosFirewall -Module SophosFirewall.Administration | Should -Not -BeNullOrEmpty
    }

    It 'both cmdlets carry the connection parameters in the fixed order and types' {
        $expectedTypes = [ordered]@{
            Firewall             = [string]
            Port                 = [int]
            Username             = [string]
            Password             = [securestring]
            SkipCertificateCheck = [switch]
            Session              = [object]
        }

        foreach ($function in 'Restart-SfosFirewall',
            'Stop-SfosFirewall') {
            $cmd = Get-Command $function -Module SophosFirewall.Administration
            $connKeys = @($cmd.Parameters.Keys | Where-Object { $expectedTypes.Contains($_) })
            $connKeys | Should -Be @($expectedTypes.Keys) -Because "$function should keep the fixed connection parameter order"

            foreach ($name in $expectedTypes.Keys) {
                $cmd.Parameters[$name].ParameterType | Should -Be $expectedTypes[$name]
            }
        }
    }

    It 'both cmdlets declare ConfirmImpact High' {
        foreach ($function in 'Restart-SfosFirewall',
            'Stop-SfosFirewall') {
            $cmd = Get-Command $function -Module SophosFirewall.Administration
            $attr = $cmd.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] }
            $attr.ConfirmImpact | Should -Be ([System.Management.Automation.ConfirmImpact]::High)
        }
    }

    It 'Restart-SfosFirewall requests web admin mode 193 with the reboot flag set' {
        Restart-SfosFirewall @conn -Reason 'Maintenance window' -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $payload = $Json | ConvertFrom-Json
            $Mode -eq 193 -and $payload.reason -eq 'Maintenance window' -and $payload.reboot -eq '1'
        }
    }

    It 'the two cmdlets differ only in the reboot flag, which is what keeps them apart on one mode' {
        Restart-SfosFirewall @conn -Reason 'Maintenance window' -Confirm:$false
        Stop-SfosFirewall @conn -Reason 'Maintenance window' -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            ($Json | ConvertFrom-Json).reboot -eq '1'
        }
        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            ($Json | ConvertFrom-Json).reboot -eq '0'
        }
    }

    It 'Restart-SfosFirewall refuses to run without a reason, which the web console marks as required' {
        (Get-Command Restart-SfosFirewall -Module SophosFirewall.Administration).Parameters['Reason'].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] } |
            ForEach-Object { $_.Mandatory } | Should -Contain $true
    }

    It 'Stop-SfosFirewall requests web admin mode 193' {
        Stop-SfosFirewall @conn -Reason 'Maintenance window' -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $Mode -eq 193
        }
    }

    It 'Stop-SfosFirewall sends the reason and the reboot flag, because an empty body is accepted and does nothing' {
        Stop-SfosFirewall @conn -Reason 'Maintenance window' -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $payload = $Json | ConvertFrom-Json
            $payload.reason -eq 'Maintenance window' -and $payload.reboot -eq '0'
        }
    }

    It 'Stop-SfosFirewall refuses to run without a reason, which the web console marks as required' {
        (Get-Command Stop-SfosFirewall -Module SophosFirewall.Administration).Parameters['Reason'].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] } |
            ForEach-Object { $_.Mandatory } | Should -Contain $true
    }

    It '-WhatIf suppresses the request entirely, on both cmdlets' {
        Restart-SfosFirewall @conn -Reason 'Maintenance window' -WhatIf
        Stop-SfosFirewall @conn -Reason 'Maintenance window' -WhatIf

        Should -Invoke -CommandName Connect-SfosWebAdmin -ModuleName SophosFirewall.Administration -Times 0 -Exactly
        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 0 -Exactly
    }

    It 'a dropped connection after the request was sent is treated as success, not an error' {
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -MockWith {
            throw [System.Net.WebException]::new('The underlying connection was closed.')
        }

        { Restart-SfosFirewall @conn -Reason 'Maintenance window' -Confirm:$false } | Should -Not -Throw
        { Stop-SfosFirewall @conn -Reason 'Maintenance window' -Confirm:$false } | Should -Not -Throw
    }

    It 'a response still carrying the login page is reported as an error naming the missing login' {
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -MockWith {
            throw "Sophos Firewall web console request (mode 417) received the login page instead of data. This happens when the session is no longer valid, or when the required headers 'X-Requested-With: XMLHttpRequest' and 'Referer' are missing from the request."
        }

        { Restart-SfosFirewall @conn -Reason 'Maintenance window' -Confirm:$false } | Should -Throw '*not logged in*'
    }
}

Describe 'Get-/Enable-/Disable-SfosAPIAccess and Add-/Remove-SfosAPIAccessAllowedHost' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
        $webAdminSession = [PSCustomObject]@{
            BaseUri              = 'https://fw.example.test:4444'
            WebSession           = $null
            Csrf                 = 'token'
            SkipCertificateCheck = $false
            RestApiToken         = 'jwt-token-value'
        }
    }

    BeforeEach {
        Mock -CommandName Connect-SfosWebAdmin -ModuleName SophosFirewall.Administration -MockWith {
            $webAdminSession
        }
    }

    It 'the connection parameters keep the fixed order and types on all five cmdlets' {
        $expectedTypes = [ordered]@{
            Firewall             = [string]
            Port                 = [int]
            Username             = [string]
            Password             = [securestring]
            SkipCertificateCheck = [switch]
            Session              = [object]
        }

        foreach ($function in 'Get-SfosAPIAccess', 'Enable-SfosAPIAccess', 'Disable-SfosAPIAccess', 'Add-SfosAPIAccessAllowedHost', 'Remove-SfosAPIAccessAllowedHost') {
            $cmd = Get-Command $function -Module SophosFirewall.Administration
            $connKeys = @($cmd.Parameters.Keys | Where-Object { $expectedTypes.Contains($_) })
            $connKeys | Should -Be @($expectedTypes.Keys) -Because "$function should keep the fixed connection parameter order"

            foreach ($name in $expectedTypes.Keys) {
                $cmd.Parameters[$name].ParameterType | Should -Be $expectedTypes[$name]
            }
        }
    }

    It 'Disable-SfosAPIAccess and Remove-SfosAPIAccessAllowedHost declare ConfirmImpact High; Enable-/Add- do not' {
        foreach ($function in 'Disable-SfosAPIAccess', 'Remove-SfosAPIAccessAllowedHost') {
            $cmd = Get-Command $function -Module SophosFirewall.Administration
            $attr = $cmd.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] }
            $attr.ConfirmImpact | Should -Be ([System.Management.Automation.ConfirmImpact]::High) -Because "$function is a security-relevant write"
        }

        foreach ($function in 'Enable-SfosAPIAccess', 'Add-SfosAPIAccessAllowedHost') {
            $cmd = Get-Command $function -Module SophosFirewall.Administration
            $attr = $cmd.ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] }
            $attr.ConfirmImpact | Should -Not -Be ([System.Management.Automation.ConfirmImpact]::High)
        }
    }

    It 'every write cmdlet in this group supports ShouldProcess' {
        foreach ($function in 'Enable-SfosAPIAccess', 'Disable-SfosAPIAccess', 'Add-SfosAPIAccessAllowedHost', 'Remove-SfosAPIAccessAllowedHost') {
            $cmd = Get-Command $function -Module SophosFirewall.Administration
            $cmd.Parameters.Keys | Should -Contain 'WhatIf' -Because "$function should support ShouldProcess"
            $cmd.Parameters.Keys | Should -Contain 'Confirm' -Because "$function should support ShouldProcess"
        }
    }

    It 'Get-SfosAPIAccess returns Enabled, AllowedHost and UpdatedAt from the REST response' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{
                apiAccess    = $true
                allowedHosts = @([PSCustomObject]@{ name = 'Host1' }, [PSCustomObject]@{ name = 'Host2' })
                updatedAt    = '2026-01-15T10:30:00Z'
            }
        }

        $result = Get-SfosAPIAccess @conn

        $result.Enabled | Should -BeTrue
        @($result.AllowedHost) | Should -Be @('Host1', 'Host2')
        $result.UpdatedAt | Should -Be ([datetime]::Parse('2026-01-15T10:30:00Z', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind))
    }

    It 'Get-SfosAPIAccess returns an empty array for AllowedHost, not $null, when the list is empty' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ apiAccess = $false; allowedHosts = @() }
        }

        $result = Get-SfosAPIAccess @conn

        ($result.AllowedHost -is [array]) | Should -BeTrue -Because 'a missing list should be @(), not $null'
        $result.AllowedHost.Count | Should -Be 0
        $result.Enabled | Should -BeFalse
    }

    It 'Enable-SfosAPIAccess sends apiAccess=true, keeping the existing allowed hosts' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            if ($Method -eq 'Patch') {
                return [PSCustomObject]@{ apiAccess = $Body.apiAccess; allowedHosts = @($Body.allowedHosts) }
            }
            return [PSCustomObject]@{ apiAccess = $false; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }) }
        }

        Enable-SfosAPIAccess @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Patch' -and $Body.apiAccess -eq $true -and @($Body.allowedHosts.name) -contains 'Host1'
        }
    }

    It 'Enable-SfosAPIAccess throws without writing when the allowed host list is empty' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ apiAccess = $false; allowedHosts = @() }
        }

        { Enable-SfosAPIAccess @conn -Confirm:$false } | Should -Throw '*allowed host list is empty*'

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Method -eq 'Patch' } -Times 0 -Exactly
    }

    It 'Enable-SfosAPIAccess -WhatIf does not contact the firewall at all' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ apiAccess = $false; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }) }
        }

        Enable-SfosAPIAccess @conn -WhatIf

        Should -Invoke -CommandName Connect-SfosWebAdmin -ModuleName SophosFirewall.Administration -Times 0 -Exactly
    }

    It 'Disable-SfosAPIAccess sends apiAccess=false, keeping the existing allowed hosts' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            if ($Method -eq 'Patch') {
                return [PSCustomObject]@{ apiAccess = $Body.apiAccess; allowedHosts = @($Body.allowedHosts) }
            }
            return [PSCustomObject]@{ apiAccess = $true; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }) }
        }

        Disable-SfosAPIAccess @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Patch' -and $Body.apiAccess -eq $false
        }
    }

    It 'Disable-SfosAPIAccess -WhatIf does not contact the firewall at all' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ apiAccess = $true; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }) }
        }

        Disable-SfosAPIAccess @conn -WhatIf

        Should -Invoke -CommandName Connect-SfosWebAdmin -ModuleName SophosFirewall.Administration -Times 0 -Exactly
    }

    It 'Add-SfosAPIAccessAllowedHost adds the name to the list, accepting pipeline input by property name' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            if ($Method -eq 'Patch') {
                return [PSCustomObject]@{ apiAccess = $Body.apiAccess; allowedHosts = @($Body.allowedHosts) }
            }
            return [PSCustomObject]@{ apiAccess = $true; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }) }
        }

        [PSCustomObject]@{ Name = 'Host2' } | Add-SfosAPIAccessAllowedHost @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Patch' -and (@($Body.allowedHosts.name) -join ',') -eq 'Host1,Host2'
        }
    }

    It 'Add-SfosAPIAccessAllowedHost does not write when the name is already in the list' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ apiAccess = $true; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }) }
        }

        Add-SfosAPIAccessAllowedHost -Name 'Host1' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Method -eq 'Patch' } -Times 0 -Exactly
    }

    It 'Remove-SfosAPIAccessAllowedHost removes the name from the list' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            if ($Method -eq 'Patch') {
                return [PSCustomObject]@{ apiAccess = $Body.apiAccess; allowedHosts = @($Body.allowedHosts) }
            }
            return [PSCustomObject]@{ apiAccess = $true; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }, [PSCustomObject]@{ name = 'Host2' }) }
        }

        Remove-SfosAPIAccessAllowedHost -Name 'Host1' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Patch' -and (@($Body.allowedHosts.name) -join ',') -eq 'Host2'
        }
    }

    It 'Remove-SfosAPIAccessAllowedHost throws naming the host when it is not in the list' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ apiAccess = $true; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }) }
        }

        { Remove-SfosAPIAccessAllowedHost -Name 'DoesNotExist' @conn -Confirm:$false } | Should -Throw "*DoesNotExist*"

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Method -eq 'Patch' } -Times 0 -Exactly
    }

    It 'Remove-SfosAPIAccessAllowedHost refuses to remove the last host while API access is enabled' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ apiAccess = $true; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }) }
        }

        { Remove-SfosAPIAccessAllowedHost -Name 'Host1' @conn -Confirm:$false } | Should -Throw '*last allowed host*'

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Method -eq 'Patch' } -Times 0 -Exactly
    }

    It 'Remove-SfosAPIAccessAllowedHost -WhatIf does not contact the firewall at all' {
        Mock -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ apiAccess = $true; allowedHosts = @([PSCustomObject]@{ name = 'Host1' }, [PSCustomObject]@{ name = 'Host2' }) }
        }

        Remove-SfosAPIAccessAllowedHost -Name 'Host1' @conn -WhatIf

        Should -Invoke -CommandName Invoke-SfosWebAdminRestRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Method -eq 'Patch' } -Times 0 -Exactly
    }
}

Describe 'Get-/Set-SfosUserPasswordComplexity' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
        $webAdminSession = [PSCustomObject]@{
            BaseUri              = 'https://fw.example.test:4444'
            WebSession           = $null
            Csrf                 = 'token'
            SkipCertificateCheck = $false
        }
    }

    BeforeEach {
        Mock -CommandName Connect-SfosWebAdmin -ModuleName SophosFirewall.Administration -MockWith {
            $webAdminSession
        }
        # The read is a GET on the generic record mode with an operation query parameter; the
        # write is a POST on its own mode. The two mocks are told apart the same way.
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 300 } -MockWith {
            [PSCustomObject]@{
                Record = [PSCustomObject]@{
                    userPasswdComplexityChk = '15'
                    chkUserPasswdLength     = '1'
                    userPasswdLength        = '10'
                    upperLowerCasePwForUser = '1'
                    numericCasePwForUser    = '1'
                    specialCasePwForUser    = '1'
                }
            }
        }
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 1212 } -MockWith {
            [PSCustomObject]@{
                transactionID = '1'
                status        = 200
                message       = 'Message.UserPasswordComplexitySettingSuccess'
                opcodeMessage = 'success'
            }
        }
    }

    It 'both cmdlets carry the connection parameters in the fixed order and types' {
        $expectedTypes = [ordered]@{
            Firewall             = [string]
            Port                 = [int]
            Username             = [string]
            Password             = [securestring]
            SkipCertificateCheck = [switch]
            Session              = [object]
        }

        foreach ($function in 'Get-SfosUserPasswordComplexity',
            'Set-SfosUserPasswordComplexity') {
            $cmd = Get-Command $function -Module SophosFirewall.Administration
            $connKeys = @($cmd.Parameters.Keys | Where-Object { $expectedTypes.Contains($_) })
            $connKeys | Should -Be @($expectedTypes.Keys) -Because "$function should keep the fixed connection parameter order"

            foreach ($name in $expectedTypes.Keys) {
                $cmd.Parameters[$name].ParameterType | Should -Be $expectedTypes[$name]
            }
        }
    }

    It 'Get-SfosUserPasswordComplexity reads the record through the web admin console' {
        $result = Get-SfosUserPasswordComplexity @conn

        $result.PasswordComplexityCheck | Should -Be 'Enable'
        $result.MinimumPasswordLength | Should -Be 'Enable'
        $result.MinimumPasswordLengthValue | Should -Be 10
        $result.IncludeAlphabeticCharacters | Should -Be 'Enable'
        $result.IncludeNumericCharacter | Should -Be 'Enable'
        $result.IncludeSpecialCharacter | Should -Be 'Enable'

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $Mode -eq 300 -and $Method -eq 'Get' -and $QueryParameter['operation'] -eq 1206
        }
    }

    It 'Get-SfosUserPasswordComplexity translates the record numbers into Enable/Disable' {
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 300 } -MockWith {
            [PSCustomObject]@{
                Record = [PSCustomObject]@{
                    userPasswdComplexityChk = '0'
                    chkUserPasswdLength     = '0'
                    userPasswdLength        = '5'
                    upperLowerCasePwForUser = '0'
                    numericCasePwForUser    = '1'
                    specialCasePwForUser    = '0'
                }
            }
        }

        $result = Get-SfosUserPasswordComplexity @conn

        $result.PasswordComplexityCheck | Should -Be 'Disable'
        $result.IncludeAlphabeticCharacters | Should -Be 'Disable'
        $result.IncludeNumericCharacter | Should -Be 'Enable'
        $result.IncludeSpecialCharacter | Should -Be 'Disable'
    }

    It 'Get-SfosUserPasswordComplexity throws when the console answers without the record' {
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 300 } -MockWith {
            [PSCustomObject]@{ CertificateList = @() }
        }

        { Get-SfosUserPasswordComplexity @conn } | Should -Throw '*without the expected data*'
    }

    It 'Set-SfosUserPasswordComplexity sends the write mode with the ajax marker' {
        Set-SfosUserPasswordComplexity @conn -MinimumPasswordLengthValue 12 -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            $Mode -eq 1212 -and $AjaxRequest
        }
    }

    It 'Set-SfosUserPasswordComplexity writes back every requirement the caller did not pass' {
        Set-SfosUserPasswordComplexity @conn -MinimumPasswordLengthValue 12 -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            # The read call reaches this filter too and carries no -Json, so the mode is
            # checked before the body is parsed.
            if ($Mode -ne 1212) { return $false }
            $payload = $Json | ConvertFrom-Json
            $payload.enableUserPasswdChk -eq '16' -and
            $payload.chkUserPasswdLength -eq '8' -and
            $payload.userPasswordLengthValue -eq '12' -and
            $payload.chkUserUpperLowerCase -eq '4' -and
            $payload.chkUserNumericCase -eq '2' -and
            $payload.chkUserSpecialCase -eq '1'
        }
    }

    It 'Set-SfosUserPasswordComplexity clears a requirement by leaving its key out' {
        Set-SfosUserPasswordComplexity @conn -IncludeSpecialCharacter 'Disable' -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            if ($Mode -ne 1212) { return $false }
            $payload = $Json | ConvertFrom-Json
            @($payload.PSObject.Properties.Name) -notcontains 'chkUserSpecialCase' -and
            $payload.chkUserNumericCase -eq '2' -and
            $payload.chkUserUpperLowerCase -eq '4'
        }
    }

    It 'Set-SfosUserPasswordComplexity throws on any status other than 200, which is the only failure signal' {
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 1212 } -MockWith {
            [PSCustomObject]@{
                status        = 500
                message       = 'Message.UserPasswordComplexitySettingFail'
                opcodeMessage = 'Failed because of Invalid Parameters'
            }
        }

        { Set-SfosUserPasswordComplexity @conn -MinimumPasswordLengthValue 12 -Confirm:$false } |
            Should -Throw '*Failed because of Invalid Parameters*'
    }

    It 'Set-SfosUserPasswordComplexity refuses a requirement write while the policy is switched off' {
        # In that state the firewall answers success and stores nothing, so a write would
        # report a change that did not happen.
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 300 } -MockWith {
            [PSCustomObject]@{
                Record = [PSCustomObject]@{
                    userPasswdComplexityChk = '0'
                    chkUserPasswdLength     = '0'
                    userPasswdLength        = '8'
                    upperLowerCasePwForUser = '0'
                    numericCasePwForUser    = '0'
                    specialCasePwForUser    = '0'
                }
            }
        }

        { Set-SfosUserPasswordComplexity @conn -MinimumPasswordLengthValue 12 -Confirm:$false } |
            Should -Throw '*-MinimumPasswordLengthValue*'

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 1212 } -Times 0 -Exactly
    }

    It 'Set-SfosUserPasswordComplexity accepts requirements when the same call switches the policy on' {
        Mock -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 300 } -MockWith {
            [PSCustomObject]@{
                Record = [PSCustomObject]@{
                    userPasswdComplexityChk = '0'
                    chkUserPasswdLength     = '0'
                    userPasswdLength        = '8'
                    upperLowerCasePwForUser = '0'
                    numericCasePwForUser    = '0'
                    specialCasePwForUser    = '0'
                }
            }
        }

        Set-SfosUserPasswordComplexity @conn -PasswordComplexityCheck 'Enable' -MinimumPasswordLength 'Enable' -MinimumPasswordLengthValue 10 -IncludeAlphabeticCharacters 'Enable' -IncludeNumericCharacter 'Enable' -IncludeSpecialCharacter 'Enable' -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -Times 1 -Exactly -ParameterFilter {
            if ($Mode -ne 1212) { return $false }
            $payload = $Json | ConvertFrom-Json
            $payload.enableUserPasswdChk -eq '16' -and
            $payload.userPasswordLengthValue -eq '10' -and
            $payload.chkUserSpecialCase -eq '1'
        }
    }

    It 'Set-SfosUserPasswordComplexity never switches the policy on by itself' {
        # The same trap from the other side: a requirement passed together with an explicit
        # 'Disable' is refused rather than quietly turning the policy on.
        { Set-SfosUserPasswordComplexity @conn -PasswordComplexityCheck 'Disable' -IncludeNumericCharacter 'Enable' -Confirm:$false } |
            Should -Throw '*-IncludeNumericCharacter*'

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 1212 } -Times 0 -Exactly
    }

    It 'Set-SfosUserPasswordComplexity refuses to enable the policy with no requirement left' {
        { Set-SfosUserPasswordComplexity @conn -PasswordComplexityCheck 'Enable' -MinimumPasswordLength 'Disable' -IncludeAlphabeticCharacters 'Disable' -IncludeNumericCharacter 'Disable' -IncludeSpecialCharacter 'Disable' -Confirm:$false } |
            Should -Throw '*at least one*'

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 1212 } -Times 0 -Exactly
    }

    It 'Set-SfosUserPasswordComplexity sends nothing with -WhatIf' {
        Set-SfosUserPasswordComplexity @conn -MinimumPasswordLengthValue 12 -WhatIf

        Should -Invoke -CommandName Invoke-SfosWebAdminRequest -ModuleName SophosFirewall.Administration -ParameterFilter { $Mode -eq 1212 } -Times 0 -Exactly
    }
}

Describe 'Get-SfosHostname' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    It 'exists with the documented parameters' {
        $cmd = Get-Command Get-SfosHostname -Module SophosFirewall.Administration
        $cmd | Should -Not -BeNullOrEmpty
        $cmd.Parameters.Keys | Should -Contain 'AsXml'
        $cmd.Parameters.Keys | Should -Contain 'Session'
    }

    It 'returns Hostname and Description parsed from AdminSettings HostnameSettings' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><AdminSettings><HostnameSettings><HostName>fw1</HostName><HostNameDesc>Branch firewall</HostNameDesc></HostnameSettings></AdminSettings></Response>' }
        }

        $result = Get-SfosHostname @conn

        $result.Hostname | Should -Be 'fw1'
        $result.Description | Should -Be 'Branch firewall'
    }

    It '-AsXml returns the raw HostnameSettings node' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><AdminSettings><HostnameSettings><HostName>fw1</HostName><HostNameDesc>Branch firewall</HostNameDesc></HostnameSettings></AdminSettings></Response>' }
        }

        $result = Get-SfosHostname @conn -AsXml

        $result | Should -BeOfType [System.Xml.XmlNode]
        $result.HostName | Should -Be 'fw1'
    }
}

Describe 'Get-SfosApplianceInfo' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    It 'combines the AdminSettings hostname, the Response root attributes and the web admin identity fields' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response APIVersion="2200.1" IPS_CAT_VER="123" IS_WIFI6="1"><Login><status>Authentication Successful</status></Login><AdminSettings><HostnameSettings><HostName>fw1</HostName><HostNameDesc>Branch firewall</HostNameDesc></HostnameSettings></AdminSettings></Response>' }
        }
        Mock -CommandName Connect-SfosWebAdmin -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{
                BaseUri                  = 'https://fw.example.test:4444'
                Csrf                     = 'token'
                DisplayModel             = 'XGS 2100'
                ApplianceKey             = 'C214000AA00000'
                Version                  = 'Sophos Firewall OS 22.0.1 GA-Build490'
                FirmwareVersionOrgFormat = '22.0.1 GA-Build490'
            }
        }

        $result = Get-SfosApplianceInfo @conn

        $result.Hostname | Should -Be 'fw1'
        $result.Description | Should -Be 'Branch firewall'
        $result.Model | Should -Be 'XGS 2100'
        $result.SerialNumber | Should -Be 'C214000AA00000'
        $result.FirmwareVersion | Should -Be 'Sophos Firewall OS 22.0.1 GA-Build490'
        $result.FirmwareVersionRaw | Should -Be '22.0.1 GA-Build490'
        $result.ApiVersion | Should -Be '2200.1'
        $result.IpsCatalogVersion | Should -Be '123'
        $result.WiFi6Capable | Should -BeTrue
    }
}

Describe 'Error handling common to every Get-*' {

    BeforeAll {
        $conn = @{
            Firewall = 'fw.example.test'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    It 'throws on a 5xx status code' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><SNMPCommunity transactionid=""><Status code="529">Invalid XML request</Status></SNMPCommunity></Response>' }
        }

        { Get-SfosSNMPCommunity @conn } | Should -Throw '*529*'
    }

    It 'throws when the login failed, even with no entity status present at all' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Failed. Invalid Username/Password.</status></Login></Response>' }
        }

        { Get-SfosSNMPCommunity @conn } | Should -Throw '*login failed*'
    }

    It '"No. of records Zero." yields an empty array rather than throwing' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><SNMPCommunity transactionid=""><Status>No. of records Zero.</Status></SNMPCommunity></Response>' }
        }

        $result = @(Get-SfosSNMPCommunity @conn)
        $result.Count | Should -Be 0
    }
}

Describe 'Session parameter (multi-session support)' {

    BeforeAll {
        $cred1 = [pscredential]::new('apiuser', (ConvertTo-SecureString 'pw1' -AsPlainText -Force))
        $cred2 = [pscredential]::new('apiuser', (ConvertTo-SecureString 'pw2' -AsPlainText -Force))
        Connect-SfosFirewall -Firewall 'fw1.example.test' -Credential $cred1 -Name 'fw1' | Out-Null
        Connect-SfosFirewall -Firewall 'fw2.example.test' -Credential $cred2 -Name 'fw2' -NoDefault | Out-Null
    }

    AfterAll { Disconnect-SfosFirewall -All }

    BeforeEach {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><SNMPCommunity transactionid=""><Status>No. of records Zero.</Status></SNMPCommunity></Response>' }
        }
    }

    It 'Resolves the named session instead of the ambient default' {
        Get-SfosSNMPCommunity -Session 'fw2' | Out-Null
        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter {
            $Firewall -eq 'fw2.example.test'
        }
    }

    It 'Uses the ambient default when -Session is omitted' {
        Get-SfosSNMPCommunity | Out-Null
        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -ParameterFilter {
            $Firewall -eq 'fw1.example.test'
        }
    }

    It 'Throws on an unknown session name without calling the API' {
        { Get-SfosSNMPCommunity -Session 'nichtda' } | Should -Throw '*No session named*'
        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Administration -Times 0 -Exactly
    }
}

