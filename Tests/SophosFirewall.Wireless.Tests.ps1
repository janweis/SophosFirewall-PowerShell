#requires -Version 5.1
#requires -Modules Pester

<#
.SYNOPSIS
    Unit tests for SophosFirewall.Wireless module.

.DESCRIPTION
    Tests for cmdlet structure and, above all, the XML actually sent to the firewall.
    Invoke-SfosApi is always mocked; no test touches a real firewall.

    Coverage: module loading/manifest agreement and the connection parameters of all 32
    exported functions (order and type); the translation between a wireless network's name
    and its hardware name, which every reference to a network on the wire carries - the
    Name element of WirelessNetworkStatus, the member list of a WirelessGrouping and the
    interface list of a Hotspot; the delete of a wireless network being addressed by
    hardware name; read-modify-write preserving fields on wireless networks, hotspots and
    voucher definitions; a time quota of 0 being omitted rather than sent; the hotspot
    always selecting the standard login page and omitting the user wrapper for the
    TermsOfUseAcceptance type; the three advanced configuration blocks being written one at
    a time; an empty walled garden reading as an empty array; -WhatIf suppressing the write;
    and error codes surfacing as exceptions naming the code.

.NOTES
    Minimum supported PowerShell version: 5.1

    Connection parameters ($conn) are built fresh inside a BeforeAll of each Describe,
    never at the script's top level, following the pattern already used across this
    project's test suites.
#>

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$script:ModulePath = Join-Path $ProjectRoot 'Modules\SophosFirewall.Wireless\SophosFirewall.Wireless.psd1'
$CoreModulePath = Join-Path $ProjectRoot 'Modules\SophosFirewall.Core\SophosFirewall.Core.psd1'

if (-not (Test-Path $script:ModulePath)) {
    Write-Error "Module manifest not found: $script:ModulePath"
    exit 1
}

Import-Module $CoreModulePath -Force
Import-Module $script:ModulePath -Force

# --------------------------------------------------------------------------------------------

Describe 'Module Loading' {
    It 'SophosFirewall.Wireless module should load' {
        Get-Module SophosFirewall.Wireless | Should -Not -BeNullOrEmpty
    }

    It 'SophosFirewall.Core dependency should load' {
        Get-Module SophosFirewall.Core | Should -Not -BeNullOrEmpty
    }

    It 'Should export exactly 32 functions' {
        (Get-Module SophosFirewall.Wireless).ExportedFunctions.Count | Should -Be 32
    }

    It 'Manifest FunctionsToExport should match the loaded module exactly' {
        $modulesDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'Modules'
        $manifestPath = Join-Path $modulesDir 'SophosFirewall.Wireless\SophosFirewall.Wireless.psd1'

        $manifest = Import-PowerShellDataFile -Path $manifestPath
        $declared = @($manifest.FunctionsToExport | Sort-Object)
        $loaded = @((Get-Module SophosFirewall.Wireless).ExportedFunctions.Keys | Sort-Object)

        $declared.Count | Should -Be 32
        $declared | Should -Be $loaded
    }

    It 'Manifest keeps Cmdlets, Variables and Aliases empty' {
        $modulesDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'Modules'
        $manifest = Import-PowerShellDataFile -Path (Join-Path $modulesDir 'SophosFirewall.Wireless\SophosFirewall.Wireless.psd1')

        @($manifest.CmdletsToExport).Count | Should -Be 0
        @($manifest.VariablesToExport).Count | Should -Be 0
        @($manifest.AliasesToExport).Count | Should -Be 0
    }
}

$script:AllFunctionCases = @(
    'Get-SfosWirelessNetwork', 'New-SfosWirelessNetwork', 'Set-SfosWirelessNetwork', 'Remove-SfosWirelessNetwork',
    'Get-SfosWirelessNetworkStatus', 'Set-SfosWirelessNetworkStatus',
    'Get-SfosWirelessGrouping', 'New-SfosWirelessGrouping', 'Set-SfosWirelessGrouping', 'Remove-SfosWirelessGrouping',
    'Add-SfosWirelessGroupingMember', 'Remove-SfosWirelessGroupingMember',
    'Get-SfosHotspot', 'New-SfosHotspot', 'Set-SfosHotspot', 'Remove-SfosHotspot',
    'Get-SfosVoucherDefinition', 'New-SfosVoucherDefinition', 'Set-SfosVoucherDefinition', 'Remove-SfosVoucherDefinition',
    'Get-SfosGeneralVoucherOptions', 'Set-SfosGeneralVoucherOptions',
    'Get-SfosLoginPageCertificate', 'Set-SfosLoginPageCertificate',
    'Get-SfosWalledGarden', 'Set-SfosWalledGarden', 'Add-SfosWalledGardenMember', 'Remove-SfosWalledGardenMember',
    'Get-SfosWirelessAccessPoint', 'Get-SfosWirelessMeshNetwork', 'Get-SfosWirelessLocalAP',
    'Get-SfosWirelessProtectionGlobalSettings'
) | ForEach-Object { @{ Function = $_ } }

$script:WriteFunctionCases = @(
    'New-SfosWirelessNetwork', 'Set-SfosWirelessNetwork', 'Remove-SfosWirelessNetwork',
    'Set-SfosWirelessNetworkStatus',
    'New-SfosWirelessGrouping', 'Set-SfosWirelessGrouping', 'Remove-SfosWirelessGrouping',
    'Add-SfosWirelessGroupingMember', 'Remove-SfosWirelessGroupingMember',
    'New-SfosHotspot', 'Set-SfosHotspot', 'Remove-SfosHotspot',
    'New-SfosVoucherDefinition', 'Set-SfosVoucherDefinition', 'Remove-SfosVoucherDefinition',
    'Set-SfosGeneralVoucherOptions', 'Set-SfosLoginPageCertificate',
    'Set-SfosWalledGarden', 'Add-SfosWalledGardenMember', 'Remove-SfosWalledGardenMember'
) | ForEach-Object { @{ Function = $_ } }

Describe 'Cmdlet existence and parameters' {

    It 'Exports <Function> with the six connection parameters in the fixed order and types' -TestCases $script:AllFunctionCases {
        param($Function)

        $cmd = Get-Command $Function -Module SophosFirewall.Wireless -ErrorAction SilentlyContinue
        $cmd | Should -Not -BeNullOrEmpty -Because "$Function should be exported"

        $expectedTypes = [ordered]@{
            Firewall             = [string]
            Port                 = [int]
            Username             = [string]
            Password             = [securestring]
            SkipCertificateCheck = [switch]
            Session              = [object]
        }

        $connKeys = @($cmd.Parameters.Keys | Where-Object { $expectedTypes.Contains($_) })
        $connKeys | Should -Be @($expectedTypes.Keys)

        foreach ($name in $expectedTypes.Keys) {
            $cmd.Parameters[$name].ParameterType | Should -Be $expectedTypes[$name]
        }
    }

    It '<Function> supports ShouldProcess' -TestCases $script:WriteFunctionCases {
        param($Function)

        $cmd = Get-Command $Function -Module SophosFirewall.Wireless
        $cmd.Parameters.Keys | Should -Contain 'WhatIf'
        $cmd.Parameters.Keys | Should -Contain 'Confirm'
    }

    It 'Every Get-* offers -AsXml' -TestCases @(
        @{ Function = 'Get-SfosWirelessNetwork' }
        @{ Function = 'Get-SfosWirelessNetworkStatus' }
        @{ Function = 'Get-SfosWirelessGrouping' }
        @{ Function = 'Get-SfosHotspot' }
        @{ Function = 'Get-SfosVoucherDefinition' }
        @{ Function = 'Get-SfosGeneralVoucherOptions' }
        @{ Function = 'Get-SfosLoginPageCertificate' }
        @{ Function = 'Get-SfosWalledGarden' }
        @{ Function = 'Get-SfosWirelessAccessPoint' }
        @{ Function = 'Get-SfosWirelessMeshNetwork' }
        @{ Function = 'Get-SfosWirelessLocalAP' }
        @{ Function = 'Get-SfosWirelessProtectionGlobalSettings' }
    ) {
        param($Function)
        (Get-Command $Function -Module SophosFirewall.Wireless).Parameters.Keys | Should -Contain 'AsXml'
    }
}

Describe 'Get-SfosWirelessNetwork' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }

        $script:TwoNetworks = '<Response><Login><status>Authentication Successful</status></Login>' +
        '<WirelessNetworks transactionid=""><HardwareName>wlguest</HardwareName><Name>Guest</Name><SSID>GuestAccess</SSID><SecurityMode>NoEncryption</SecurityMode><Status>Enable</Status><ClientTraffic>SeparateZone</ClientTraffic><Description /><FrequencyBand>2.4GHz</FrequencyBand><ClientIsolation>Disabled</ClientIsolation><HideSSID>Disabled</HideSSID><TimeBasedAccess>Disabled</TimeBasedAccess><FastTransition>Disabled</FastTransition><MACFiltering>None</MACFiltering><Zone>WiFi</Zone><IPAddress>10.20.30.1</IPAddress><Netmask>255.255.255.0</Netmask></WirelessNetworks>' +
        '<WirelessNetworks transactionid=""><HardwareName>wlstaff</HardwareName><Name>Staff</Name><SSID>StaffNet</SSID><SecurityMode>WPA2Personal</SecurityMode><Status>Enable</Status><ClientTraffic>BridgetoAPLAN</ClientTraffic><Description /><FrequencyBand>2.4and5GHz</FrequencyBand><ClientIsolation>Disabled</ClientIsolation><HideSSID>Disabled</HideSSID><TimeBasedAccess>Disabled</TimeBasedAccess><FastTransition>Disabled</FastTransition><MACFiltering>None</MACFiltering><Key>secret</Key><Encryption>AES(secure)</Encryption></WirelessNetworks>' +
        '</Response>'
    }

    It 'returns an empty array for a filter with no matches' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><WirelessNetworks transactionid=""><Status>No. of records Zero.</Status></WirelessNetworks></Response>' }
        }

        $result = Get-SfosWirelessNetwork -NameLike 'nothing' @conn

        @($result).Count | Should -Be 0
    }

    It 'sends at most one filter key and combines the second filter locally with AND' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:TwoNetworks }
        }

        $result = Get-SfosWirelessNetwork -NameLike 'a' -SSIDLike 'StaffNet' @conn

        @($result).Count | Should -Be 1
        $result[0].Name | Should -Be 'Staff'

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<key name="Name" criteria="like">a</key>' -and
            $InnerXml -notmatch 'SSID'
        }
    }

    It '-AsXml returns the same set as the object output' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:TwoNetworks }
        }

        $xml = @(Get-SfosWirelessNetwork -SSIDLike 'StaffNet' -AsXml @conn)

        $xml.Count | Should -Be 1
        $xml[0].Name | Should -Be 'Staff'
    }
}

Describe 'New-SfosWirelessNetwork and Set-SfosWirelessNetwork' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }

        $script:OneNetwork = '<Response><Login><status>Authentication Successful</status></Login>' +
        '<WirelessNetworks transactionid=""><HardwareName>wlstaff</HardwareName><Name>Staff</Name><SSID>StaffNet</SSID><SecurityMode>WPA2Personal</SecurityMode><Status>Disable</Status><ClientTraffic>BridgetoAPLAN</ClientTraffic><Description>on site</Description><FrequencyBand>2.4and5GHz</FrequencyBand><ClientIsolation>Disabled</ClientIsolation><HideSSID>Disabled</HideSSID><TimeBasedAccess>Disabled</TimeBasedAccess><FastTransition>Disabled</FastTransition><MACFiltering>None</MACFiltering><Key>secret</Key><Encryption>AES(secure)</Encryption></WirelessNetworks>' +
        '</Response>'
        $script:Ok = '<Response><WirelessNetworks><Status code="200">Configuration applied successfully.</Status></WirelessNetworks></Response>'
    }

    It 'sends the fields the firewall insists on even though they are documented as optional' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:Ok }
        }

        New-SfosWirelessNetwork -Name 'Staff' -HardwareName 'wlstaff' -SSID 'StaffNet' -SecurityMode WPA2Personal `
            -Key 'secret' -ClientTraffic BridgetoAPLAN -FrequencyBand 2.4and5GHz @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="add">' -and
            $InnerXml -match '<Encryption>AES\(secure\)</Encryption>' -and
            $InnerXml -match '<FastTransition>Disabled</FastTransition>' -and
            $InnerXml -match '<MACFiltering>None</MACFiltering>'
        }
    }

    It 'never sends Status on a create, because the firewall ignores it' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:Ok }
        }

        New-SfosWirelessNetwork -Name 'Staff' -HardwareName 'wlstaff' -SSID 'StaffNet' -SecurityMode NoEncryption `
            -ClientTraffic BridgetoAPLAN -FrequencyBand 2.4GHz @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -notmatch '<Status>'
        }
    }

    It 'refuses SeparateZone without zone, address and netmask before contacting the firewall' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:Ok }
        }

        { New-SfosWirelessNetwork -Name 'Guest' -HardwareName 'wlguest' -SSID 'GuestAccess' -SecurityMode NoEncryption `
                -ClientTraffic SeparateZone -FrequencyBand 2.4GHz @conn -Confirm:$false } | Should -Throw '*requires -Zone*'

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 0 -Exactly
    }

    It 'keeps every field the caller did not pass, and writes the hardware name back unchanged' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Get>') { [PSCustomObject]@{ Content = $script:OneNetwork } }
            else { [PSCustomObject]@{ Content = $script:Ok } }
        }

        Set-SfosWirelessNetwork -Name 'Staff' -ClientIsolation Enabled @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<HardwareName>wlstaff</HardwareName>' -and
            $InnerXml -match '<ClientIsolation>Enabled</ClientIsolation>' -and
            $InnerXml -match '<Description>on site</Description>' -and
            $InnerXml -match '<Key>secret</Key>'
        }
    }

    It 'never sends Status on an update either, so a disabled network stays disabled' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Get>') { [PSCustomObject]@{ Content = $script:OneNetwork } }
            else { [PSCustomObject]@{ Content = $script:Ok } }
        }

        Set-SfosWirelessNetwork -Name 'Staff' -Description 'changed' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and $InnerXml -notmatch '<Status>'
        }
    }

    It '-WhatIf reads but never writes' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:OneNetwork }
        }

        Set-SfosWirelessNetwork -Name 'Staff' -Description 'changed' @conn -WhatIf

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 0 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation='
        }
    }

    It 'throws naming the code when the firewall refuses the create' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = '<Response><WirelessNetworks><Status code="502">Operation failed. Entity having same name already exists.</Status></WirelessNetworks></Response>' }
        }

        { New-SfosWirelessNetwork -Name 'Staff' -HardwareName 'wlstaff' -SSID 'StaffNet' -SecurityMode NoEncryption `
                -ClientTraffic BridgetoAPLAN -FrequencyBand 2.4GHz @conn -Confirm:$false } | Should -Throw '*502*'
    }
}

Describe 'Remove-SfosWirelessNetwork - addressed by hardware name' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }

        $script:OneNetwork = '<Response><Login><status>Authentication Successful</status></Login><WirelessNetworks transactionid=""><HardwareName>wlstaff</HardwareName><Name>Staff</Name><SSID>StaffNet</SSID><SecurityMode>NoEncryption</SecurityMode><Status>Enable</Status><ClientTraffic>BridgetoAPLAN</ClientTraffic><FrequencyBand>2.4GHz</FrequencyBand></WirelessNetworks></Response>'
        $script:Empty = '<Response><Login><status>Authentication Successful</status></Login><WirelessNetworks transactionid=""><Status>No. of records Zero.</Status></WirelessNetworks></Response>'
    }

    It 'sends HardwareName, not Name - a delete by name removes nothing' {
        $script:calls = 0
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Remove>') {
                [PSCustomObject]@{ Content = '<Response><WirelessNetworks><Status code="200">Configuration applied successfully.</Status></WirelessNetworks></Response>' }
            }
            elseif ($script:calls++ -eq 0) { [PSCustomObject]@{ Content = $script:OneNetwork } }
            else { [PSCustomObject]@{ Content = $script:Empty } }
        }

        Remove-SfosWirelessNetwork -Name 'Staff' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Remove>' -and
            $InnerXml -match '<HardwareName>wlstaff</HardwareName>' -and
            $InnerXml -notmatch '<Name>'
        }
    }

    It 'throws when the network is still there after a reported success' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Remove>') {
                [PSCustomObject]@{ Content = '<Response><WirelessNetworks><Status code="200">Configuration applied successfully.</Status></WirelessNetworks></Response>' }
            }
            else { [PSCustomObject]@{ Content = $script:OneNetwork } }
        }

        { Remove-SfosWirelessNetwork -Name 'Staff' @conn -Confirm:$false } | Should -Throw '*still present*'
    }

    It 'says the object was not found instead of passing the firewall wording through' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:Empty }
        }

        { Remove-SfosWirelessNetwork -Name 'Nothing' @conn -Confirm:$false } | Should -Throw "*'Nothing' was not found*"
    }
}

Describe 'WirelessNetworkStatus - keyed by hardware name' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }

        $script:Networks = '<Response><Login><status>Authentication Successful</status></Login><WirelessNetworks transactionid=""><HardwareName>wlstaff</HardwareName><Name>Staff</Name><SSID>StaffNet</SSID><SecurityMode>NoEncryption</SecurityMode><Status>Enable</Status><ClientTraffic>BridgetoAPLAN</ClientTraffic><FrequencyBand>2.4GHz</FrequencyBand></WirelessNetworks></Response>'
        $script:Statuses = '<Response><Login><status>Authentication Successful</status></Login><WirelessNetworkStatus transactionid=""><Name>wlstaff</Name><Status>Enable</Status></WirelessNetworkStatus></Response>'
    }

    It 'reports the network name next to the hardware name the API returns' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match 'WirelessNetworkStatus') { [PSCustomObject]@{ Content = $script:Statuses } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        $result = Get-SfosWirelessNetworkStatus @conn

        @($result).Count | Should -Be 1
        $result[0].Name | Should -Be 'Staff'
        $result[0].HardwareName | Should -Be 'wlstaff'
        $result[0].Status | Should -Be 'Enable'
    }

    It 'sends no server-side filter, because the key would match the hardware name' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match 'WirelessNetworkStatus') { [PSCustomObject]@{ Content = $script:Statuses } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        $result = Get-SfosWirelessNetworkStatus -NameLike 'Staff' @conn

        @($result).Count | Should -Be 1
        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Get><WirelessNetworkStatus>' -and $InnerXml -notmatch '<Filter>'
        }
    }

    It 'writes the hardware name, so the request is not answered with 526' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') {
                [PSCustomObject]@{ Content = '<Response><WirelessNetworkStatus><Status code="200">Configuration applied successfully.</Status></WirelessNetworkStatus></Response>' }
            }
            elseif ($InnerXml -match 'WirelessNetworkStatus') { [PSCustomObject]@{ Content = $script:Statuses } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        Set-SfosWirelessNetworkStatus -Name 'Staff' -Status Disable @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<Name>wlstaff</Name>' -and
            $InnerXml -match '<Status>Disable</Status>'
        }
    }
}

Describe 'WirelessGrouping - members on the wire are hardware names' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }

        $script:Networks = '<Response><Login><status>Authentication Successful</status></Login><WirelessNetworks transactionid=""><HardwareName>wlguest</HardwareName><Name>Guest</Name><SSID>GuestAccess</SSID><SecurityMode>NoEncryption</SecurityMode><Status>Enable</Status><ClientTraffic>BridgetoAPLAN</ClientTraffic><FrequencyBand>2.4GHz</FrequencyBand></WirelessNetworks></Response>'
        $script:Group = '<Response><Login><status>Authentication Successful</status></Login><WirelessGrouping transactionid=""><Name>DefaultGroup</Name><WirelessNetworks><Network>wlguest</Network></WirelessNetworks><VLANTagging>Disable</VLANTagging></WirelessGrouping></Response>'
        $script:Ok = '<Response><WirelessGrouping><Status code="200">Configuration applied successfully.</Status></WirelessGrouping></Response>'
    }

    It 'reports the member as the network name, not the hardware name' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match 'WirelessGrouping') { [PSCustomObject]@{ Content = $script:Group } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        $result = Get-SfosWirelessGrouping @conn

        @($result[0].NetworkList) | Should -Be @('Guest')
    }

    It 'translates a member name into the hardware name on a create' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') { [PSCustomObject]@{ Content = $script:Ok } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        New-SfosWirelessGrouping -Name 'APGroup' -Network @('Guest') @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="add">' -and
            $InnerXml -match '<Network>wlguest</Network>' -and
            $InnerXml -notmatch '<Network>Guest</Network>'
        }
    }

    It 'adds a member without dropping the ones already there' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') { [PSCustomObject]@{ Content = $script:Ok } }
            elseif ($InnerXml -match 'WirelessGrouping') { [PSCustomObject]@{ Content = $script:Group } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        Add-SfosWirelessGroupingMember -Name 'DefaultGroup' -Network @('Staff') @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<Network>wlguest</Network>' -and
            $InnerXml -match '<Network>Staff</Network>'
        }
    }

    It 'refuses to remove a member the group does not have' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match 'WirelessGrouping') { [PSCustomObject]@{ Content = $script:Group } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        { Remove-SfosWirelessGroupingMember -Name 'DefaultGroup' -Network @('Staff') @conn -Confirm:$false } |
            Should -Throw '*does not contain*'
    }

    It 'omits the member wrapper for a group without networks' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:Ok }
        }

        New-SfosWirelessGrouping -Name 'APGroup' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -notmatch '<WirelessNetworks>'
        }
    }
}

Describe 'Hotspot' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }

        $script:Networks = '<Response><Login><status>Authentication Successful</status></Login><WirelessNetworks transactionid=""><HardwareName>wlguest</HardwareName><Name>Guest</Name><SSID>GuestAccess</SSID><SecurityMode>NoEncryption</SecurityMode><Status>Enable</Status><ClientTraffic>SeparateZone</ClientTraffic><FrequencyBand>2.4GHz</FrequencyBand></WirelessNetworks></Response>'
        $script:Hotspot = '<Response><Login><status>Authentication Successful</status></Login><Hotspot transactionid=""><Name>GuestPortal</Name><Description>front desk</Description><Interfaces><Interface>wlguest</Interface></Interfaces><ApplicationFilterPolicy>None</ApplicationFilterPolicy><WebFilterPolicy>None</WebFilterPolicy><IPSPolicy>None</IPSPolicy><QoSPolicy>None</QoSPolicy><RedirectHTTPS>Disable</RedirectHTTPS><HostnameType>None (IP Address)</HostnameType><HotspotType>TermsOfUseAcceptance</HotspotType><RedirectURL>Disable</RedirectURL><RestoreDefault>Disable</RestoreDefault><Hostname /><SessionExpiry>After24hours</SessionExpiry><TermsOfUse>Use is logged.</TermsOfUse></Hotspot></Response>'
        $script:Ok = '<Response><Hotspot><Status code="200">Configuration applied successfully.</Status></Hotspot></Response>'
    }

    It 'translates the interface into the hardware name of the wireless network' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') { [PSCustomObject]@{ Content = $script:Ok } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        New-SfosHotspot -Name 'GuestPortal' -Interface 'Guest' -HotspotType TermsOfUseAcceptance `
            -SessionExpiry After24hours -TermsOfUse 'Use is logged.' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Interface>wlguest</Interface>' -and
            $InnerXml -notmatch '<Interface>Guest</Interface>'
        }
    }

    It 'passes an interface that is no wireless network through unchanged' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') { [PSCustomObject]@{ Content = $script:Ok } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        New-SfosHotspot -Name 'WiredPortal' -Interface 'Port3' -HotspotType TermsOfUseAcceptance `
            -SessionExpiry After24hours -TermsOfUse 'Use is logged.' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Interface>Port3</Interface>'
        }
    }

    It 'always selects the standard login page' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') { [PSCustomObject]@{ Content = $script:Ok } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        New-SfosHotspot -Name 'GuestPortal' -Interface 'Guest' -HotspotType TermsOfUseAcceptance `
            -SessionExpiry After24hours -TermsOfUse 'Use is logged.' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation=' -and
            $InnerXml -match '<RestoreDefault>Disable</RestoreDefault>'
        }
    }

    It 'omits the user wrapper for a terms-of-use hotspot, which has no administrative users' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') { [PSCustomObject]@{ Content = $script:Ok } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        New-SfosHotspot -Name 'GuestPortal' -Interface 'Guest' -HotspotType TermsOfUseAcceptance `
            -SessionExpiry After24hours -TermsOfUse 'Use is logged.' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation=' -and
            $InnerXml -notmatch '<Users>'
        }
    }

    It 'refuses a voucher hotspot without administrative users before contacting the firewall' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:Ok }
        }

        { New-SfosHotspot -Name 'GuestPortal' -Interface 'Guest' -HotspotType Voucher -Voucher '1 Day' `
                @conn -Confirm:$false } | Should -Throw '*requires -User*'

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 0 -Exactly
    }

    It 'keeps the fields the caller did not pass on an update' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') { [PSCustomObject]@{ Content = $script:Ok } }
            elseif ($InnerXml -match '<Hotspot>') { [PSCustomObject]@{ Content = $script:Hotspot } }
            else { [PSCustomObject]@{ Content = $script:Networks } }
        }

        Set-SfosHotspot -Name 'GuestPortal' -SessionExpiry After6hours @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation="update">' -and
            $InnerXml -match '<SessionExpiry>After6hours</SessionExpiry>' -and
            $InnerXml -match '<TermsOfUse>Use is logged.</TermsOfUse>' -and
            $InnerXml -match '<Description>front desk</Description>' -and
            $InnerXml -match '<Interface>wlguest</Interface>'
        }
    }
}

Describe 'VoucherDefinition - the zero that cannot be written' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }

        $script:Voucher = '<Response><Login><status>Authentication Successful</status></Login><VoucherDefinition transactionid=""><Name>1 Day</Name><Description>front desk</Description><ValidityPeriod>1</ValidityPeriod><ValidityUnit>Days</ValidityUnit><TimeQuota>0</TimeQuota><QuotaUnit>Hours</QuotaUnit><DataVolume>2</DataVolume><DataUnit>GB</DataUnit></VoucherDefinition></Response>'
        $script:Ok = '<Response><VoucherDefinition><Status code="200">Configuration applied successfully.</Status></VoucherDefinition></Response>'
    }

    It 'omits a time quota of 0 read back from the firewall instead of writing it' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Get>') { [PSCustomObject]@{ Content = $script:Voucher } }
            else { [PSCustomObject]@{ Content = $script:Ok } }
        }

        Set-SfosVoucherDefinition -Name '1 Day' -Description 'changed' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -notmatch '<TimeQuota>' -and
            $InnerXml -match '<DataVolume>2</DataVolume>' -and
            $InnerXml -match '<Description>changed</Description>'
        }
    }

    It '-ClearDataVolume drops the limit by leaving the field out' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Get>') { [PSCustomObject]@{ Content = $script:Voucher } }
            else { [PSCustomObject]@{ Content = $script:Ok } }
        }

        Set-SfosVoucherDefinition -Name '1 Day' -ClearDataVolume @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation=' -and
            $InnerXml -notmatch '<DataVolume>'
        }
    }

    It 'refuses a limit and its clearing switch in the same call' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:Voucher }
        }

        { Set-SfosVoucherDefinition -Name '1 Day' -DataVolume 3 -ClearDataVolume @conn -Confirm:$false } |
            Should -Throw '*contradict*'
    }

    It 'throws naming the code when a written zero is refused' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Get>') { [PSCustomObject]@{ Content = $script:Voucher } }
            else { [PSCustomObject]@{ Content = '<Response><VoucherDefinition><Status code="501">Configuration parameters validation failed.</Status></VoucherDefinition></Response>' } }
        }

        { Set-SfosVoucherDefinition -Name '1 Day' -TimeQuota 5 @conn -Confirm:$false } | Should -Throw '*501*'
    }
}

Describe 'AdvancedConfiguration - one sub-block per write, status under that sub-block' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }

        $script:Advanced = '<Response><Login><status>Authentication Successful</status></Login><AdvancedConfiguration transactionid=""><GeneralVoucherOptions><DeleteOption>Disable</DeleteOption><DeleteExpiredVouchersAfter>3</DeleteExpiredVouchersAfter></GeneralVoucherOptions><LoginPageCertificate><Certificate>ApplianceCertificate</Certificate></LoginPageCertificate><WalledGarden><AllowedNetworks>Update-Server</AllowedNetworks></WalledGarden></AdvancedConfiguration></Response>'
        $script:AdvancedEmptyGarden = '<Response><Login><status>Authentication Successful</status></Login><AdvancedConfiguration transactionid=""><GeneralVoucherOptions><DeleteOption>Disable</DeleteOption><DeleteExpiredVouchersAfter>3</DeleteExpiredVouchersAfter></GeneralVoucherOptions><LoginPageCertificate><Certificate>ApplianceCertificate</Certificate></LoginPageCertificate></AdvancedConfiguration></Response>'
    }

    It 'reads an absent walled garden block as an empty list' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = $script:AdvancedEmptyGarden }
        }

        $result = Get-SfosWalledGarden @conn

        ($null -eq $result.AllowedNetworkList) | Should -Be $false
        @($result.AllowedNetworkList).Count | Should -Be 0
    }

    It 'writes only the general voucher options and evaluates their own status node' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') {
                [PSCustomObject]@{ Content = '<Response><GeneralVoucherOptions><Status code="200">Configuration applied successfully.</Status></GeneralVoucherOptions></Response>' }
            }
            else { [PSCustomObject]@{ Content = $script:Advanced } }
        }

        Set-SfosGeneralVoucherOptions -DeleteOption Enable @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<GeneralVoucherOptions>' -and
            $InnerXml -match '<DeleteOption>Enable</DeleteOption>' -and
            $InnerXml -match '<DeleteExpiredVouchersAfter>3</DeleteExpiredVouchersAfter>' -and
            $InnerXml -notmatch '<WalledGarden>' -and
            $InnerXml -notmatch '<LoginPageCertificate>'
        }
    }

    It 'omits a retention period of 0, which the firewall refuses on a write' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') {
                [PSCustomObject]@{ Content = '<Response><GeneralVoucherOptions><Status code="200">Configuration applied successfully.</Status></GeneralVoucherOptions></Response>' }
            }
            else {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><AdvancedConfiguration transactionid=""><GeneralVoucherOptions><DeleteOption>Disable</DeleteOption><DeleteExpiredVouchersAfter>0</DeleteExpiredVouchersAfter></GeneralVoucherOptions></AdvancedConfiguration></Response>' }
            }
        }

        Set-SfosGeneralVoucherOptions -DeleteOption Enable @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<Set operation=' -and
            $InnerXml -notmatch '<DeleteExpiredVouchersAfter>'
        }
    }

    It 'reports a rejected login page certificate as an error naming the code' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = '<Response><LoginPageCertificate><Status code="501">Configuration parameters validation failed.</Status></LoginPageCertificate></Response>' }
        }

        { Set-SfosLoginPageCertificate -Certificate 'NoSuchCertificate' @conn -Confirm:$false } | Should -Throw '*501*'
    }

    It 'adds a walled garden entry without dropping the ones already there' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match '<Set operation=') {
                [PSCustomObject]@{ Content = '<Response><WalledGarden><Status code="200">Configuration applied successfully.</Status></WalledGarden></Response>' }
            }
            else { [PSCustomObject]@{ Content = $script:Advanced } }
        }

        Add-SfosWalledGardenMember -AllowedNetwork 'Payment-Gateway' @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<AllowedNetworks>Update-Server</AllowedNetworks>' -and
            $InnerXml -match '<AllowedNetworks>Payment-Gateway</AllowedNetworks>'
        }
    }

    It 'empties the walled garden when asked to, and sends no empty element' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = '<Response><WalledGarden><Status code="200">Configuration applied successfully.</Status></WalledGarden></Response>' }
        }

        Set-SfosWalledGarden -AllowedNetwork @() @conn -Confirm:$false

        Should -Invoke -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -Times 1 -Exactly -ParameterFilter {
            $InnerXml -match '<WalledGarden>' -and $InnerXml -notmatch '<AllowedNetworks>'
        }
    }
}

Describe 'Read-only wireless hardware cmdlets' {

    BeforeAll {
        $conn = @{
            Firewall = '192.0.2.1'
            Port     = 4444
            Username = 'apiuser'
            Password = (ConvertTo-SecureString 'pw' -AsPlainText -Force)
        }
    }

    It 'returns an empty array when no access point is registered' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><WirelessAccessPoint transactionid=""><Status>No. of records Zero.</Status></WirelessAccessPoint></Response>' }
        }

        $result = Get-SfosWirelessAccessPoint @conn

        @($result).Count | Should -Be 0
    }

    It 'maps the documented access point elements, including the 2.4 GHz channel and the mesh list' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><WirelessAccessPoint transactionid=""><ID>A40016ADB63B7F1</ID><Label>AP30</Label><Country>Germany</Country><Group>DefaultGroup</Group><WirelessNetworks><Network>wlguest</Network></WirelessNetworks><MeshNetwoks><MeshNetwok><MeshID>mesh1</MeshID><Role>RootAccessPoint</Role></MeshNetwok></MeshNetwoks><Channel2.4GHz>Auto</Channel2.4GHz><DynChan>Enable</DynChan><TXPower>100%</TXPower><Band>2.4GHz</Band><AllowedChannels>1,2,3</AllowedChannels></WirelessAccessPoint></Response>' }
        }

        $result = Get-SfosWirelessAccessPoint @conn

        @($result).Count | Should -Be 1
        $result[0].ID | Should -Be 'A40016ADB63B7F1'
        $result[0].'Channel2.4GHz' | Should -Be 'Auto'
        @($result[0].NetworkList) | Should -Be @('wlguest')
        @($result[0].MeshNetworkList).Count | Should -Be 1
        $result[0].MeshNetworkList[0].MeshID | Should -Be 'mesh1'
    }

    It 'returns the mesh members of a mesh network as objects' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><WirelessMeshNetworks transactionid=""><MeshID>mesh1</MeshID><FrequencyBand>5GHz</FrequencyBand><Description /><AccessPoints><MeshNetwork><AccessPoint>AP30</AccessPoint><Role>RootAccessPoint</Role></MeshNetwork></AccessPoints></WirelessMeshNetworks></Response>' }
        }

        $result = Get-SfosWirelessMeshNetwork @conn

        $result[0].MeshID | Should -Be 'mesh1'
        $result[0].AccessPointList[0].Role | Should -Be 'RootAccessPoint'
    }

    It 'reads the built-in access point and the global settings' {
        Mock -CommandName Invoke-SfosApi -ModuleName SophosFirewall.Wireless -MockWith {
            if ($InnerXml -match 'WirelessLocalAP') {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><WirelessLocalAP transactionid=""><Id>LocalWifi0</Id><Country>DE</Country><Channel>Auto</Channel><BridgeToEthernet>Disable</BridgeToEthernet><TXPower>100%</TXPower><MaxSSID>8</MaxSSID><Band>2.4GHz</Band><Type>local_ap</Type></WirelessLocalAP></Response>' }
            }
            else {
                [PSCustomObject]@{ Content = '<Response><Login><status>Authentication Successful</status></Login><WirelessProtectionGlobalSettings transactionid=""><EnableWirelessProtection>Enable</EnableWirelessProtection><NotificationTimeout>5</NotificationTimeout><RADIUSServer>None</RADIUSServer><secondaryRADIUSServer>None</secondaryRADIUSServer></WirelessProtectionGlobalSettings></Response>' }
            }
        }

        (Get-SfosWirelessLocalAP @conn)[0].Id | Should -Be 'LocalWifi0'

        $settings = Get-SfosWirelessProtectionGlobalSettings @conn
        $settings.EnableWirelessProtection | Should -Be 'Enable'
        $settings.SecondaryRADIUSServer | Should -Be 'None'
    }
}
