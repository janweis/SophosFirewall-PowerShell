#requires -Version 5.1
#requires -Modules @{ ModuleName = 'SophosFirewall.Core'; ModuleVersion = '1.4.3' }
<#
    SophosFirewall.Wireless
    =======================
    PowerShell module for the Sophos Firewall (SFOS) PROTECT > Wireless area: wireless
    networks and their enable/disable switch, access point groups, the hotspot and its
    voucher definitions, and the hotspot advanced configuration - general voucher options,
    login page certificate and walled garden. Read access is also provided for the access
    points, mesh networks, the built-in local access point and the wireless protection
    global settings.

    Total Functions: 40 (32 exported plus 8 internal helpers) - see README.md for the
    full cmdlet table.

    Requires SophosFirewall.Core (>= 1.4.3) for transport, session state and status
    evaluation. All XML building and entity parsing happens here; all HTTP(S) happens in
    Core.

    API reference:
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/
#>

#region WirelessNetwork

<#
        .SYNOPSIS
        Retrieves the wireless networks configured on a Sophos Firewall.

        .DESCRIPTION
        Retrieves the wireless networks defined under PROTECT > Wireless > Wireless networks.
        Use this cmdlet to inventory the SSIDs an appliance broadcasts, to check their
        security mode and network integration before a change, and to pipe an object into
        Set-SfosWirelessNetwork or Remove-SfosWirelessNetwork. Returns PowerShell objects by
        default; use -AsXml for the raw XML nodes. The cmdlet only reads and requires an open
        connection from Connect-SfosFirewall, or the connection parameters supplied directly.

        Filters are applied on the firewall where the API supports it and always re-applied
        locally, so several filters combine with AND. Matching is a substring comparison in
        both places; an asterisk is not a wildcard.

        .PARAMETER NameLike
        Optional. Returns only networks whose name contains this text. If omitted, all
        networks are returned.

        .PARAMETER SSIDLike
        Optional. Returns only networks whose SSID contains this text. Applied locally after
        the response is received. If omitted, the SSID is not considered.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML nodes sent by the firewall instead of PowerShell
        objects. The same filters apply, so both forms return the same set.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per wireless network with the
        properties Name, HardwareName, SSID, SecurityMode, Status, ClientTraffic, Description,
        FrequencyBand, ClientIsolation, HideSSID, TimeBasedAccess, FastTransition,
        MACFiltering, MACList, Key, Encryption, Zone, IPAddress, Netmask, InterfaceStatus,
        BridgetoVLANid and ClientVlanId. Returns System.Xml.XmlElement when -AsXml is used,
        and an empty array when no network matches.

        .NOTES
        Status reports whether the network is currently broadcast. It is changed with
        Set-SfosWirelessNetworkStatus, not through this entity.

        The passphrase of a personal-mode network is returned in clear text in the Key
        property. Treat the output accordingly and do not write it to a transcript or log.

        .EXAMPLE
        Get-SfosWirelessNetwork

        Lists every wireless network on the firewall.

        .EXAMPLE
        Get-SfosWirelessNetwork | Format-Table Name, SSID, SecurityMode, ClientTraffic, Status

        Produces a short inventory of the SSIDs an appliance broadcasts and how each one is
        integrated into the local network.

        .EXAMPLE
        Get-SfosWirelessNetwork -NameLike 'Guest' -AsXml

        Returns the raw XML of the matching networks, for example to inspect a field the
        standard output does not contain.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessnetworks/wirelessnetworks.html

        .LINK
        New-SfosWirelessNetwork

        .LINK
        Set-SfosWirelessNetworkStatus
#>
function Get-SfosWirelessNetwork {
    [CmdletBinding()]
    param(
        [string]$NameLike,

        [string]$SSIDLike,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    # At most one server-side key, and only one that is known to be evaluated. SFOS drops
    # every key after the first and ignores unsupported ones instead of rejecting them,
    # which would silently turn a filter into a full listing.
    $filterXml = ''
    if ($NameLike) {
        $nameLikeEsc = ConvertTo-SfosXmlEscaped -Text $NameLike
        $filterXml = ('<Filter><key name="Name" criteria="like">{0}</key></Filter>' -f $nameLikeEsc)
    }

    $inner = @"
<Get>
  <WirelessNetworks>
    $filterXml
  </WirelessNetworks>
</Get>
"@

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve WirelessNetworks objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessNetworks' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/WirelessNetworks[Name]' | ForEach-Object -Process { $_.Node }

    $objects = foreach ($node in @($nodes)) {
        [PSCustomObject]@{
            Name            = [string]$node.Name
            HardwareName    = [string]$node.HardwareName
            SSID            = [string]$node.SSID
            SecurityMode    = [string]$node.SecurityMode
            Status          = [string]$node.Status
            ClientTraffic   = [string]$node.ClientTraffic
            Description     = [string]$node.Description
            FrequencyBand   = [string]$node.FrequencyBand
            ClientIsolation = [string]$node.ClientIsolation
            HideSSID        = [string]$node.HideSSID
            TimeBasedAccess = [string]$node.TimeBasedAccess
            FastTransition  = [string]$node.FastTransition
            MACFiltering    = [string]$node.MACFiltering
            MACList         = [string]$node.MACList
            Key             = [string]$node.Key
            Encryption      = [string]$node.Encryption
            Zone            = [string]$node.Zone
            IPAddress       = [string]$node.IPAddress
            Netmask         = [string]$node.Netmask
            InterfaceStatus = [string]$node.InterfaceStatus
            BridgetoVLANid  = [string]$node.BridgetoVLANid
            ClientVlanId    = [string]$node.ClientVlanId
        }
    }

    # Every requested filter is applied again locally and combined with AND, because the
    # firewall evaluates at most the first key.
    $objects = @($objects)
    if ($NameLike) {
        $objects = @($objects | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }
    if ($SSIDLike) {
        $objects = @($objects | Where-Object -FilterScript { $_.SSID -like "*$SSIDLike*" })
    }

    if ($AsXml) {
        $keptNames = @($objects | ForEach-Object -Process { $_.Name })
        return @($nodes | Where-Object -FilterScript { $keptNames -contains $_.Name })
    }

    return $objects
}

<#
        .SYNOPSIS
        Builds the translation between the name and the hardware name of every wireless
        network. Internal helper, not exported.

        .DESCRIPTION
        Every other entity in this module refers to a wireless network by its hardware name:
        the enable/disable switch, the member list of an access point group and the interface
        list of a hotspot all carry the hardware name, while the cmdlets of this module speak
        the network name throughout. This helper reads the networks once and returns both
        directions of the translation.

        .PARAMETER Params
        Required. The resolved connection parameters from Resolve-SfosParameters.
#>
function Get-SfosWirelessNetworkNameMap {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [object]$Params
    )

    $networks = @(Get-SfosWirelessNetwork -Firewall $Params.Firewall `
            -Port $Params.Port `
            -Username $Params.Username `
            -Password $Params.Password `
            -SkipCertificateCheck:$Params.SkipCertificateCheck)

    $toHardwareName = @{}
    $toName = @{}

    foreach ($network in $networks) {
        $networkName = [string]$network.Name
        $hardwareName = [string]$network.HardwareName
        if (-not $networkName -or -not $hardwareName) { continue }
        if (-not $toHardwareName.ContainsKey($networkName)) { $toHardwareName[$networkName] = $hardwareName }
        if (-not $toName.ContainsKey($hardwareName)) { $toName[$hardwareName] = $networkName }
    }

    return @{ ToHardwareName = $toHardwareName; ToName = $toName }
}

<#
        .SYNOPSIS
        Translates wireless network names into the hardware names the firewall expects in a
        reference. Internal helper, not exported.

        .DESCRIPTION
        Used wherever a request refers to a wireless network: the member list of an access
        point group and the interface list of a hotspot. A value that matches no wireless
        network is passed through unchanged, so a hotspot can still name an Ethernet
        interface, and the firewall decides whether the value is valid.

        .PARAMETER Params
        Required. The resolved connection parameters from Resolve-SfosParameters.

        .PARAMETER Name
        Optional. The network names to translate. An empty list is answered with an empty
        list and costs no request.
#>
function ConvertTo-SfosWirelessNetworkHardwareName {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [object]$Params,

        [AllowEmptyCollection()]
        [string[]]$Name
    )

    # Where-Object, not just @(): an unbound [string[]] arrives as $null, and @($null) is a
    # one-element array holding $null.
    $list = @($Name | Where-Object { $_ })
    if ($list.Count -eq 0) {
        return @()
    }

    $nameMap = Get-SfosWirelessNetworkNameMap -Params $Params

    return @($list | ForEach-Object -Process {
            if ($nameMap.ToHardwareName.ContainsKey($_)) { $nameMap.ToHardwareName[$_] } else { $_ }
        })
}

<#
        .SYNOPSIS
        Creates a wireless network on a Sophos Firewall.

        .DESCRIPTION
        Creates a wireless network under PROTECT > Wireless > Wireless networks using the
        Sophos Firewall XML API. Use this cmdlet to publish a new SSID and decide how its
        clients reach the local network. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with administrative permission.

        The new network takes effect on the access points assigned to it, so a network that
        is created with the wrong client traffic mode or the wrong zone can expose an
        internal segment. Preview the call with -WhatIf, and note that the firewall applies
        the change immediately; no separate commit or reload is required.

        A new network is always created in the enabled state. The firewall ignores an
        enabled flag sent with the create request, so use Set-SfosWirelessNetworkStatus
        afterwards to switch a network off.

        .PARAMETER Name
        Required. Descriptive name of the wireless network, up to 58 characters. This is the
        name the other cmdlets in this module address the network by.

        .PARAMETER HardwareName
        Required. Short interface name the firewall assigns to the network, up to 10
        characters. It cannot be changed afterwards and it is the element the firewall
        expects when the network is deleted.

        .PARAMETER SSID
        Required. Service Set Identifier broadcast to clients, up to 32 characters. The
        characters ^ ; ' " and \ are not accepted.

        .PARAMETER SecurityMode
        Required. Encryption and authentication mode of the network. One of 'NoEncryption',
        'WEPOpen', 'WPAPersonal', 'WPA2Personal', 'WPA2/WPAPersonal', 'WPAEnterprise',
        'WPA2Enterprise' or 'WPA2/WPAEnterprise'.

        .PARAMETER Key
        Required for a personal or WEP mode, ignored otherwise. Passphrase that protects the
        network. The firewall stores and returns it in clear text.

        .PARAMETER ClientTraffic
        Required. How the wireless clients are integrated into the local network.
        'SeparateZone' puts them on an interface of their own and needs -Zone, -IPAddress and
        -Netmask. 'BridgetoAPLAN' bridges them into the network of the access point.
        'BridgetoVLAN' bridges them into a VLAN and needs -BridgetoVLANid.

        .PARAMETER Zone
        Required for -ClientTraffic SeparateZone, ignored otherwise. Name of an existing zone
        the new interface is placed in.

        .PARAMETER IPAddress
        Required for -ClientTraffic SeparateZone, ignored otherwise. IPv4 address of the
        interface the firewall creates for the network.

        .PARAMETER Netmask
        Required for -ClientTraffic SeparateZone, ignored otherwise. Subnet mask in dotted
        decimal notation, for example 255.255.255.0.

        .PARAMETER BridgetoVLANid
        Required for -ClientTraffic BridgetoVLAN, ignored otherwise. VLAN ID between 0 and
        4095 the wireless clients become part of.

        .PARAMETER ClientVlanId
        Optional. How the client VLAN is assigned, either 'Static' or 'RadiusAndStatic'. If
        omitted, the field is not sent and the firewall applies its own default.

        .PARAMETER Description
        Optional. Free-text description. If omitted, an empty description is stored.

        .PARAMETER Encryption
        Optional. Encryption algorithm, for example 'AES(secure)' or 'TKIP(only abg)'.
        Default 'AES(secure)'. Not applicable to -SecurityMode NoEncryption or WEPOpen; for
        every other security mode the firewall rejects a request that omits the field, even
        though it is documented as optional.

        .PARAMETER FrequencyBand
        Required. Band the assigned access points transmit on. One of '2.4GHz', '5GHz' or
        '2.4and5GHz'.

        .PARAMETER ClientIsolation
        Optional. 'Enabled' prevents clients of this network from reaching one another.
        Default 'Disabled'.

        .PARAMETER HideSSID
        Optional. 'Enabled' stops the SSID from being broadcast. Default 'Disabled'.

        .PARAMETER FastTransition
        Optional. 'Enabled' allows clients to roam between access points without a full
        reauthentication. Default 'Disabled'. The firewall requires this field on every
        create request even though it is documented as optional.

        .PARAMETER MACFiltering
        Optional. Which MAC addresses may associate: 'None', 'Allowlist' or 'Blocklist'.
        Default 'None'. The firewall requires this field on every create request even though
        it is documented as optional.

        .PARAMETER MACList
        Required for -MACFiltering Allowlist or Blocklist, ignored otherwise. Name of the MAC
        host or MAC host group that holds the addresses.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        request.

        .EXAMPLE
        New-SfosWirelessNetwork -Name 'Staff' -HardwareName 'wlstaff' -SSID 'Staff' -SecurityMode WPA2Personal -Key 'ChooseAStrongPassphrase' -ClientTraffic BridgetoAPLAN -FrequencyBand 2.4and5GHz -WhatIf

        Shows what the call would create without sending it to the firewall.

        .EXAMPLE
        New-SfosWirelessNetwork -Name 'Staff' -HardwareName 'wlstaff' -SSID 'Staff' -SecurityMode WPA2Personal -Key 'ChooseAStrongPassphrase' -ClientTraffic BridgetoAPLAN -FrequencyBand 2.4and5GHz

        Creates a personal-mode network whose clients are bridged into the network of the
        access point.

        .EXAMPLE
        New-SfosWirelessNetwork -Name 'Guest' -HardwareName 'wlguest' -SSID 'Guest' -SecurityMode NoEncryption -ClientTraffic SeparateZone -Zone 'WiFi' -IPAddress '10.20.30.1' -Netmask '255.255.255.0' -FrequencyBand 2.4GHz -ClientIsolation Enabled

        Creates an open guest network on an interface of its own, with clients isolated from
        one another.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessnetworks/operations/AddWirelessNetwork%26UpdateWirelessNetwork.html

        .LINK
        Get-SfosWirelessNetwork

        .LINK
        Set-SfosWirelessNetworkStatus
#>
function New-SfosWirelessNetwork {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateLength(1, 58)]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateLength(1, 10)]
        [string]$HardwareName,

        [Parameter(Mandatory)]
        [ValidateLength(1, 32)]
        [string]$SSID,

        [Parameter(Mandatory)]
        [ValidateSet('NoEncryption', 'WEPOpen', 'WPAPersonal', 'WPA2Personal', 'WPA2/WPAPersonal',
            'WPAEnterprise', 'WPA2Enterprise', 'WPA2/WPAEnterprise')]
        [string]$SecurityMode,

        [string]$Key,

        [Parameter(Mandatory)]
        [ValidateSet('SeparateZone', 'BridgetoAPLAN', 'BridgetoVLAN')]
        [string]$ClientTraffic,

        [string]$Zone,

        [string]$IPAddress,

        [string]$Netmask,

        [ValidateRange(0, 4095)]
        [int]$BridgetoVLANid,

        [ValidateSet('Static', 'RadiusAndStatic')]
        [string]$ClientVlanId,

        [string]$Description,

        [string]$Encryption = 'AES(secure)',

        [Parameter(Mandatory)]
        [ValidateSet('2.4GHz', '5GHz', '2.4and5GHz')]
        [string]$FrequencyBand,

        [ValidateSet('Enabled', 'Disabled')]
        [string]$ClientIsolation = 'Disabled',

        [ValidateSet('Enabled', 'Disabled')]
        [string]$HideSSID = 'Disabled',

        [ValidateSet('Enabled', 'Disabled')]
        [string]$FastTransition = 'Disabled',

        [ValidateSet('None', 'Allowlist', 'Blocklist')]
        [string]$MACFiltering = 'None',

        [string]$MACList,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    if ($ClientTraffic -eq 'SeparateZone' -and -not ($Zone -and $IPAddress -and $Netmask)) {
        throw "The WirelessNetworks object '$Name' cannot be created: -ClientTraffic SeparateZone requires -Zone, -IPAddress and -Netmask."
    }
    if ($ClientTraffic -eq 'BridgetoVLAN' -and -not $PSBoundParameters.ContainsKey('BridgetoVLANid')) {
        throw "The WirelessNetworks object '$Name' cannot be created: -ClientTraffic BridgetoVLAN requires -BridgetoVLANid."
    }
    if ($SecurityMode -match 'Personal|WEPOpen' -and -not $Key) {
        throw "The WirelessNetworks object '$Name' cannot be created: -SecurityMode $SecurityMode requires -Key."
    }
    if ($SecurityMode -notmatch 'NoEncryption|WEPOpen' -and -not $Encryption) {
        throw "The WirelessNetworks object '$Name' cannot be created: -SecurityMode $SecurityMode requires -Encryption."
    }
    if ($MACFiltering -ne 'None' -and -not $MACList) {
        throw "The WirelessNetworks object '$Name' cannot be created: -MACFiltering $MACFiltering requires -MACList."
    }

    if (-not $PSCmdlet.ShouldProcess("WirelessNetworks '$Name' on $($params.Firewall)", 'Create')) {
        return
    }

    $inner = New-SfosWirelessNetworkXml -Operation 'add' `
        -Name $Name -HardwareName $HardwareName -SSID $SSID -SecurityMode $SecurityMode `
        -Key $Key -ClientTraffic $ClientTraffic -Zone $Zone -IPAddress $IPAddress -Netmask $Netmask `
        -BridgetoVLANid $(if ($PSBoundParameters.ContainsKey('BridgetoVLANid')) { [string]$BridgetoVLANid } else { '' }) `
        -ClientVlanId $ClientVlanId -Description $Description -Encryption $Encryption `
        -FrequencyBand $FrequencyBand -ClientIsolation $ClientIsolation -HideSSID $HideSSID `
        -TimeBasedAccess '' -FastTransition $FastTransition -MACFiltering $MACFiltering -MACList $MACList

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to create WirelessNetworks object '$Name': $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessNetworks' -Action 'create' -Target $Name
}

<#
        .SYNOPSIS
        Builds the inner XML for a wireless network create or update request. Internal
        helper, not exported.

        .DESCRIPTION
        Shared by New-SfosWirelessNetwork and Set-SfosWirelessNetwork so both send the same
        element order and the same conditional fields. Only values that apply to the chosen
        client traffic mode, security mode and MAC filtering mode are emitted.

        .PARAMETER Operation
        Required. 'add' or 'update'.

        .PARAMETER Name
        Required. Descriptive name of the network.

        .PARAMETER HardwareName
        Required. Short interface name of the network.

        .PARAMETER SSID
        Required. Service Set Identifier.

        .PARAMETER SecurityMode
        Required. Security mode of the network.

        .PARAMETER Key
        Optional. Passphrase, emitted only for a personal or WEP mode.

        .PARAMETER ClientTraffic
        Required. Client integration mode.

        .PARAMETER Zone
        Optional. Zone, emitted only for SeparateZone.

        .PARAMETER IPAddress
        Optional. Interface address, emitted only for SeparateZone.

        .PARAMETER Netmask
        Optional. Subnet mask, emitted only for SeparateZone.

        .PARAMETER BridgetoVLANid
        Optional. VLAN ID as a string, emitted only for BridgetoVLAN.

        .PARAMETER ClientVlanId
        Optional. Client VLAN assignment mode.

        .PARAMETER Description
        Optional. Free-text description.

        .PARAMETER Encryption
        Optional. Encryption algorithm.

        .PARAMETER FrequencyBand
        Required. Frequency band.

        .PARAMETER ClientIsolation
        Required. Client isolation flag.

        .PARAMETER HideSSID
        Required. SSID broadcast flag.

        .PARAMETER TimeBasedAccess
        Optional. Time-based access flag; omitted when empty.

        .PARAMETER FastTransition
        Required. Fast transition flag.

        .PARAMETER MACFiltering
        Required. MAC filtering mode.

        .PARAMETER MACList
        Optional. MAC host or MAC host group, emitted only when MAC filtering is active.
#>
function New-SfosWirelessNetworkXml {
    # This function builds a string in memory and sends nothing, so it changes no state and
    # needs no ShouldProcess. It is not exported.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an XML string in memory; performs no API call and changes no state.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][ValidateSet('add', 'update')][string]$Operation,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$HardwareName,
        [Parameter(Mandatory)][string]$SSID,
        [Parameter(Mandatory)][string]$SecurityMode,
        [AllowEmptyString()][string]$Key,
        [Parameter(Mandatory)][string]$ClientTraffic,
        [AllowEmptyString()][string]$Zone,
        [AllowEmptyString()][string]$IPAddress,
        [AllowEmptyString()][string]$Netmask,
        [AllowEmptyString()][string]$BridgetoVLANid,
        [AllowEmptyString()][string]$ClientVlanId,
        [AllowEmptyString()][string]$Description,
        [AllowEmptyString()][string]$Encryption,
        [Parameter(Mandatory)][string]$FrequencyBand,
        [Parameter(Mandatory)][string]$ClientIsolation,
        [Parameter(Mandatory)][string]$HideSSID,
        [AllowEmptyString()][string]$TimeBasedAccess,
        [Parameter(Mandatory)][string]$FastTransition,
        [Parameter(Mandatory)][string]$MACFiltering,
        [AllowEmptyString()][string]$MACList
    )

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('    <Name>{0}</Name>' -f (ConvertTo-SfosXmlEscaped -Text $Name))
    $lines.Add('    <HardwareName>{0}</HardwareName>' -f (ConvertTo-SfosXmlEscaped -Text $HardwareName))
    $lines.Add('    <SSID>{0}</SSID>' -f (ConvertTo-SfosXmlEscaped -Text $SSID))
    $lines.Add('    <SecurityMode>{0}</SecurityMode>' -f (ConvertTo-SfosXmlEscaped -Text $SecurityMode))

    if ($SecurityMode -match 'Personal|WEPOpen') {
        $lines.Add('    <Key>{0}</Key>' -f (ConvertTo-SfosXmlEscaped -Text $Key))
    }
    # Encryption is documented as optional with a default, but the firewall refuses any
    # request that leaves it out while the security mode is an encrypting one.
    if ($SecurityMode -notmatch 'NoEncryption|WEPOpen') {
        $lines.Add('    <Encryption>{0}</Encryption>' -f (ConvertTo-SfosXmlEscaped -Text $Encryption))
    }

    $lines.Add('    <ClientTraffic>{0}</ClientTraffic>' -f (ConvertTo-SfosXmlEscaped -Text $ClientTraffic))

    if ($ClientTraffic -eq 'SeparateZone') {
        $lines.Add('    <Zone>{0}</Zone>' -f (ConvertTo-SfosXmlEscaped -Text $Zone))
        $lines.Add('    <IPAddress>{0}</IPAddress>' -f (ConvertTo-SfosXmlEscaped -Text $IPAddress))
        $lines.Add('    <Netmask>{0}</Netmask>' -f (ConvertTo-SfosXmlEscaped -Text $Netmask))
    }
    if ($ClientTraffic -eq 'BridgetoVLAN' -and $BridgetoVLANid) {
        $lines.Add('    <BridgetoVLANid>{0}</BridgetoVLANid>' -f (ConvertTo-SfosXmlEscaped -Text $BridgetoVLANid))
    }
    if ($ClientVlanId) {
        $lines.Add('    <ClientVlanId>{0}</ClientVlanId>' -f (ConvertTo-SfosXmlEscaped -Text $ClientVlanId))
    }

    $lines.Add('    <Description>{0}</Description>' -f (ConvertTo-SfosXmlEscaped -Text $Description))
    $lines.Add('    <FrequencyBand>{0}</FrequencyBand>' -f (ConvertTo-SfosXmlEscaped -Text $FrequencyBand))
    $lines.Add('    <ClientIsolation>{0}</ClientIsolation>' -f (ConvertTo-SfosXmlEscaped -Text $ClientIsolation))
    $lines.Add('    <HideSSID>{0}</HideSSID>' -f (ConvertTo-SfosXmlEscaped -Text $HideSSID))

    if ($TimeBasedAccess) {
        $lines.Add('    <TimeBasedAccess>{0}</TimeBasedAccess>' -f (ConvertTo-SfosXmlEscaped -Text $TimeBasedAccess))
    }

    # FastTransition and MACFiltering are documented as optional but the firewall refuses a
    # request that leaves either out, so both are always sent - the same as Encryption above.
    $lines.Add('    <FastTransition>{0}</FastTransition>' -f (ConvertTo-SfosXmlEscaped -Text $FastTransition))
    $lines.Add('    <MACFiltering>{0}</MACFiltering>' -f (ConvertTo-SfosXmlEscaped -Text $MACFiltering))

    if ($MACFiltering -ne 'None' -and $MACList) {
        $lines.Add('    <MACList>{0}</MACList>' -f (ConvertTo-SfosXmlEscaped -Text $MACList))
    }

    return @"
<Set operation="$Operation">
  <WirelessNetworks>
$($lines -join "`n")
  </WirelessNetworks>
</Set>
"@
}

<#
        .SYNOPSIS
        Updates a wireless network on a Sophos Firewall.

        .DESCRIPTION
        Updates a wireless network under PROTECT > Wireless > Wireless networks using the
        Sophos Firewall XML API. The cmdlet reads the current network first and writes the
        complete object back, overriding only the fields the caller passed explicitly; every
        other field keeps its value on the firewall. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with administrative permission.

        Changing the security mode, the client traffic mode or the zone of a live network
        disconnects the clients associated with it and can move them into a different
        segment. Preview the call with -WhatIf. The firewall applies the change immediately;
        no separate commit or reload is required.

        The hardware name of a network cannot be changed and is always written back
        unchanged. The enabled state is not part of this entity; use
        Set-SfosWirelessNetworkStatus for it.

        .PARAMETER Name
        Required. Name of the network to update. Accepts pipeline input by value or by
        property name, so Get-SfosWirelessNetwork can be piped into this cmdlet.

        .PARAMETER SSID
        Optional. New Service Set Identifier, up to 32 characters. If omitted, the existing
        value is kept.

        .PARAMETER SecurityMode
        Optional. New security mode. One of 'NoEncryption', 'WEPOpen', 'WPAPersonal',
        'WPA2Personal', 'WPA2/WPAPersonal', 'WPAEnterprise', 'WPA2Enterprise' or
        'WPA2/WPAEnterprise'. If omitted, the existing value is kept. Switching to a personal
        or WEP mode from a mode that has no passphrase stored requires -Key in the same call.

        .PARAMETER Key
        Optional. New passphrase for a personal or WEP mode. If omitted, the passphrase
        stored on the firewall is kept.

        .PARAMETER ClientTraffic
        Optional. New client integration mode: 'SeparateZone', 'BridgetoAPLAN' or
        'BridgetoVLAN'. If omitted, the existing value is kept. Switching to SeparateZone
        requires -Zone, -IPAddress and -Netmask unless those values are already stored;
        switching to BridgetoVLAN requires -BridgetoVLANid on the same terms.

        .PARAMETER Zone
        Optional. Zone of the interface for -ClientTraffic SeparateZone. If omitted, the
        existing value is kept.

        .PARAMETER IPAddress
        Optional. Interface address for -ClientTraffic SeparateZone. If omitted, the existing
        value is kept.

        .PARAMETER Netmask
        Optional. Subnet mask for -ClientTraffic SeparateZone. If omitted, the existing value
        is kept.

        .PARAMETER BridgetoVLANid
        Optional. VLAN ID between 0 and 4095 for -ClientTraffic BridgetoVLAN. If omitted, the
        existing value is kept.

        .PARAMETER ClientVlanId
        Optional. Client VLAN assignment mode, 'Static' or 'RadiusAndStatic'. If omitted, the
        existing value is kept.

        .PARAMETER Description
        Optional. New free-text description. Pass an empty string to clear it. If omitted,
        the existing value is kept.

        .PARAMETER Encryption
        Optional. New encryption algorithm, for example 'AES(secure)'. If omitted, the
        existing value is kept. Every security mode except NoEncryption and WEPOpen needs a
        value here, so switching to an encrypting mode from one of those two requires it in
        the same call.

        .PARAMETER FrequencyBand
        Optional. New band: '2.4GHz', '5GHz' or '2.4and5GHz'. If omitted, the existing value
        is kept.

        .PARAMETER ClientIsolation
        Optional. 'Enabled' or 'Disabled'. If omitted, the existing value is kept.

        .PARAMETER HideSSID
        Optional. 'Enabled' or 'Disabled'. If omitted, the existing value is kept.

        .PARAMETER TimeBasedAccess
        Optional. 'Enabled' or 'Disabled'. If omitted, the existing value is kept. The
        schedule that belongs to a time-based network is not returned by the API and is
        therefore not written back; see the notes.

        .PARAMETER FastTransition
        Optional. 'Enabled' or 'Disabled'. If omitted, the existing value is kept.

        .PARAMETER MACFiltering
        Optional. 'None', 'Allowlist' or 'Blocklist'. If omitted, the existing value is kept.

        .PARAMETER MACList
        Optional. MAC host or MAC host group used by -MACFiltering. If omitted, the existing
        value is kept.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosWirelessNetwork.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the network does not exist
        or the firewall rejects the update.

        .NOTES
        The schedule of a network whose time-based access is enabled is accepted by the API
        but never returned by it, so this cmdlet cannot preserve it. Updating such a network
        can clear its schedule; re-assign the schedule in the web console afterwards, or
        restrict updates to networks that do not use time-based access.

        .EXAMPLE
        Set-SfosWirelessNetwork -Name 'Guest' -ClientIsolation Enabled -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosWirelessNetwork -Name 'Guest' -ClientIsolation Enabled

        Isolates the clients of the guest network from one another and leaves every other
        field unchanged.

        .EXAMPLE
        Get-SfosWirelessNetwork -NameLike 'Guest' | Set-SfosWirelessNetwork -Description 'Visitor access'

        Reads the matching network and updates its description through the pipeline.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessnetworks/operations/AddWirelessNetwork%26UpdateWirelessNetwork.html

        .LINK
        Get-SfosWirelessNetwork

        .LINK
        Set-SfosWirelessNetworkStatus
#>
function Set-SfosWirelessNetwork {
    # One parameter set on purpose: with ValueFromPipelineByPropertyName, PowerShell fixes
    # the parameter set before it binds properties, so set-specific fields would never be
    # bound for a piped object. The combinations are validated in the body instead.
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 58)]
        [string]$Name,

        [ValidateLength(1, 32)]
        [string]$SSID,

        [ValidateSet('NoEncryption', 'WEPOpen', 'WPAPersonal', 'WPA2Personal', 'WPA2/WPAPersonal',
            'WPAEnterprise', 'WPA2Enterprise', 'WPA2/WPAEnterprise')]
        [string]$SecurityMode,

        [string]$Key,

        [ValidateSet('SeparateZone', 'BridgetoAPLAN', 'BridgetoVLAN')]
        [string]$ClientTraffic,

        [string]$Zone,

        [string]$IPAddress,

        [string]$Netmask,

        [ValidateRange(0, 4095)]
        [int]$BridgetoVLANid,

        [ValidateSet('Static', 'RadiusAndStatic')]
        [string]$ClientVlanId,

        [AllowEmptyString()]
        [string]$Description,

        [string]$Encryption,

        [ValidateSet('2.4GHz', '5GHz', '2.4and5GHz')]
        [string]$FrequencyBand,

        [ValidateSet('Enabled', 'Disabled')]
        [string]$ClientIsolation,

        [ValidateSet('Enabled', 'Disabled')]
        [string]$HideSSID,

        [ValidateSet('Enabled', 'Disabled')]
        [string]$TimeBasedAccess,

        [ValidateSet('Enabled', 'Disabled')]
        [string]$FastTransition,

        [ValidateSet('None', 'Allowlist', 'Blocklist')]
        [string]$MACFiltering,

        [string]$MACList,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $bp = $PSBoundParameters

        $existing = @(Get-SfosWirelessNetwork -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The WirelessNetworks object '$Name' was not found."
        }
        $current = $existing[0]

        # ContainsKey, not a truthiness test, so an explicitly empty value can clear a field.
        $targetSSID = if ($bp.ContainsKey('SSID')) { $SSID } else { [string]$current.SSID }
        $targetSecurityMode = if ($bp.ContainsKey('SecurityMode')) { $SecurityMode } else { [string]$current.SecurityMode }
        $targetKey = if ($bp.ContainsKey('Key')) { $Key } else { [string]$current.Key }
        $targetClientTraffic = if ($bp.ContainsKey('ClientTraffic')) { $ClientTraffic } else { [string]$current.ClientTraffic }
        $targetZone = if ($bp.ContainsKey('Zone')) { $Zone } else { [string]$current.Zone }
        $targetIPAddress = if ($bp.ContainsKey('IPAddress')) { $IPAddress } else { [string]$current.IPAddress }
        $targetNetmask = if ($bp.ContainsKey('Netmask')) { $Netmask } else { [string]$current.Netmask }
        $targetBridgetoVLANid = if ($bp.ContainsKey('BridgetoVLANid')) { [string]$BridgetoVLANid } else { [string]$current.BridgetoVLANid }
        $targetClientVlanId = if ($bp.ContainsKey('ClientVlanId')) { $ClientVlanId } else { [string]$current.ClientVlanId }
        $targetDescription = if ($bp.ContainsKey('Description')) { $Description } else { [string]$current.Description }
        $targetEncryption = if ($bp.ContainsKey('Encryption')) { $Encryption } else { [string]$current.Encryption }
        $targetFrequencyBand = if ($bp.ContainsKey('FrequencyBand')) { $FrequencyBand } else { [string]$current.FrequencyBand }
        $targetClientIsolation = if ($bp.ContainsKey('ClientIsolation')) { $ClientIsolation } else { [string]$current.ClientIsolation }
        $targetHideSSID = if ($bp.ContainsKey('HideSSID')) { $HideSSID } else { [string]$current.HideSSID }
        $targetTimeBasedAccess = if ($bp.ContainsKey('TimeBasedAccess')) { $TimeBasedAccess } else { [string]$current.TimeBasedAccess }
        $targetFastTransition = if ($bp.ContainsKey('FastTransition')) { $FastTransition } else { [string]$current.FastTransition }
        $targetMACFiltering = if ($bp.ContainsKey('MACFiltering')) { $MACFiltering } else { [string]$current.MACFiltering }
        $targetMACList = if ($bp.ContainsKey('MACList')) { $MACList } else { [string]$current.MACList }

        if (-not $targetClientIsolation) { $targetClientIsolation = 'Disabled' }
        if (-not $targetHideSSID) { $targetHideSSID = 'Disabled' }
        if (-not $targetFastTransition) { $targetFastTransition = 'Disabled' }
        if (-not $targetMACFiltering) { $targetMACFiltering = 'None' }

        if ($targetClientTraffic -eq 'SeparateZone' -and -not ($targetZone -and $targetIPAddress -and $targetNetmask)) {
            throw "The WirelessNetworks object '$Name' cannot be updated: client traffic mode SeparateZone requires a zone, an IP address and a netmask, and the firewall has no value stored for all three."
        }
        if ($targetClientTraffic -eq 'BridgetoVLAN' -and -not $targetBridgetoVLANid) {
            throw "The WirelessNetworks object '$Name' cannot be updated: client traffic mode BridgetoVLAN requires -BridgetoVLANid, and the firewall has no value stored for it."
        }
        if ($targetSecurityMode -match 'Personal|WEPOpen' -and -not $targetKey) {
            throw "The WirelessNetworks object '$Name' cannot be updated: security mode $targetSecurityMode requires -Key, and the firewall has no passphrase stored for it."
        }
        if ($targetSecurityMode -notmatch 'NoEncryption|WEPOpen' -and -not $targetEncryption) {
            throw "The WirelessNetworks object '$Name' cannot be updated: security mode $targetSecurityMode requires -Encryption, and the firewall has no value stored for it."
        }
        if ($targetMACFiltering -ne 'None' -and -not $targetMACList) {
            throw "The WirelessNetworks object '$Name' cannot be updated: MAC filtering mode $targetMACFiltering requires -MACList, and the firewall has no value stored for it."
        }

        if (-not $PSCmdlet.ShouldProcess("WirelessNetworks '$Name' on $($params.Firewall)", 'Update')) {
            return
        }

        $inner = New-SfosWirelessNetworkXml -Operation 'update' `
            -Name $Name -HardwareName ([string]$current.HardwareName) -SSID $targetSSID -SecurityMode $targetSecurityMode `
            -Key $targetKey -ClientTraffic $targetClientTraffic -Zone $targetZone -IPAddress $targetIPAddress `
            -Netmask $targetNetmask -BridgetoVLANid $targetBridgetoVLANid -ClientVlanId $targetClientVlanId `
            -Description $targetDescription -Encryption $targetEncryption -FrequencyBand $targetFrequencyBand `
            -ClientIsolation $targetClientIsolation -HideSSID $targetHideSSID -TimeBasedAccess $targetTimeBasedAccess `
            -FastTransition $targetFastTransition -MACFiltering $targetMACFiltering -MACList $targetMACList

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to update WirelessNetworks object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessNetworks' -Action 'update' -Target $Name
    }
}

<#
        .SYNOPSIS
        Removes a wireless network from a Sophos Firewall.

        .DESCRIPTION
        Deletes a wireless network under PROTECT > Wireless > Wireless networks using the
        Sophos Firewall XML API. The cmdlet looks the network up first and throws if it does
        not exist, addresses the delete request by the network's hardware name, and reads the
        object back afterwards to confirm that it is gone. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with administrative permission.

        Deleting a network stops its SSID from being broadcast and disconnects every client
        associated with it. A network in SeparateZone mode also loses the interface the
        firewall created for it, together with any firewall rule that referenced it. Preview
        the call with -WhatIf.

        .PARAMETER Name
        Required. Name of the network to delete. Accepts pipeline input by value or by
        property name, so Get-SfosWirelessNetwork can be piped into this cmdlet.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosWirelessNetwork.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the network does not exist,
        if the firewall rejects the request, or if the network is still present afterwards.

        .NOTES
        The firewall identifies a wireless network by its hardware name for a delete request.
        A delete addressed by the descriptive name is answered with an empty status code and
        removes nothing, so this cmdlet resolves the hardware name itself.

        .EXAMPLE
        Remove-SfosWirelessNetwork -Name 'Guest' -WhatIf

        Shows what the call would delete without sending it to the firewall.

        .EXAMPLE
        Remove-SfosWirelessNetwork -Name 'Guest'

        Deletes the guest network and confirms that it is gone.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessnetworks/wirelessnetworks.html

        .LINK
        Get-SfosWirelessNetwork
#>
function Remove-SfosWirelessNetwork {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 58)]
        [string]$Name,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $existing = @(Get-SfosWirelessNetwork -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The WirelessNetworks object '$Name' was not found."
        }

        $hardwareName = [string]$existing[0].HardwareName
        if (-not $hardwareName) {
            throw "The WirelessNetworks object '$Name' has no hardware name, which the firewall needs to identify it for deletion."
        }

        if (-not $PSCmdlet.ShouldProcess("WirelessNetworks '$Name' on $($params.Firewall)", 'Remove')) {
            return
        }

        # Addressed by HardwareName, not by Name: a delete sent with <Name> is answered with
        # an empty status code and leaves the network in place.
        $hardwareNameEsc = ConvertTo-SfosXmlEscaped -Text $hardwareName

        $inner = @"
<Remove>
  <WirelessNetworks>
    <HardwareName>$hardwareNameEsc</HardwareName>
  </WirelessNetworks>
</Remove>
"@

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to remove WirelessNetworks object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessNetworks' -Action 'remove' -Target $Name

        $stillThere = @(Get-SfosWirelessNetwork -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($stillThere.Count -gt 0) {
            throw "The firewall reported success but the WirelessNetworks object '$Name' is still present."
        }
    }
}

#endregion

#region WirelessNetworkStatus

<#
        .SYNOPSIS
        Retrieves the enabled state of the wireless networks on a Sophos Firewall.

        .DESCRIPTION
        Reads the on/off switch of every wireless network under PROTECT > Wireless >
        Wireless networks. Use this cmdlet to check which SSIDs an appliance is currently
        broadcasting without reading the full network definition. Returns PowerShell objects
        by default; use -AsXml for the raw XML nodes. The cmdlet only reads and requires an
        open connection from Connect-SfosFirewall, or the connection parameters supplied
        directly.

        This entity identifies a network by its hardware name, not by its name, so the cmdlet
        reads the wireless networks as well and reports both. That costs a second request per
        call.

        The filter is applied locally, using a substring comparison; an asterisk is not a
        wildcard. It is not sent to the firewall, because the server-side filter of this
        entity matches the hardware name and would drop networks whose name differs from it.

        .PARAMETER NameLike
        Optional. Returns only the entries whose network name contains this text. If omitted,
        every network is returned.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML nodes sent by the firewall instead of PowerShell
        objects. The same filter applies, so both forms return the same set.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per wireless network with the
        properties Name, HardwareName and Status. Returns System.Xml.XmlElement when -AsXml
        is used, and an empty array when no network matches.

        .NOTES
        The Name element of the raw XML carries the hardware name of the network. The Name
        property of the output object carries the network name, taken from the wireless
        network of that hardware name; where no such network is found, both properties carry
        the value the firewall returned.

        .EXAMPLE
        Get-SfosWirelessNetworkStatus

        Lists every wireless network with its current enabled state.

        .EXAMPLE
        Get-SfosWirelessNetworkStatus | Where-Object Status -eq 'Disable'

        Returns the networks that are defined but not currently broadcast.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/updatewlnetstatus/updatewlnetstatus.html

        .LINK
        Set-SfosWirelessNetworkStatus
#>
function Get-SfosWirelessNetworkStatus {
    [CmdletBinding()]
    param(
        [string]$NameLike,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    # No server-side filter: the key of this entity matches the hardware name, so a filter
    # carrying a network name would drop every network whose two names differ.
    $inner = '<Get><WirelessNetworkStatus></WirelessNetworkStatus></Get>'

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve WirelessNetworkStatus objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessNetworkStatus' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/WirelessNetworkStatus[Name]' | ForEach-Object -Process { $_.Node }

    $nameMap = Get-SfosWirelessNetworkNameMap -Params $params

    $objects = foreach ($node in @($nodes)) {
        $hardwareName = [string]$node.Name
        $networkName = $hardwareName
        if ($nameMap.ToName.ContainsKey($hardwareName)) { $networkName = $nameMap.ToName[$hardwareName] }

        [PSCustomObject]@{
            Name         = $networkName
            HardwareName = $hardwareName
            Status       = [string]$node.Status
        }
    }

    $objects = @($objects)
    if ($NameLike) {
        $objects = @($objects | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }

    if ($AsXml) {
        $keptNames = @($objects | ForEach-Object -Process { $_.HardwareName })
        return @($nodes | Where-Object -FilterScript { $keptNames -contains $_.Name })
    }

    return $objects
}

<#
        .SYNOPSIS
        Switches a wireless network on a Sophos Firewall on or off.

        .DESCRIPTION
        Enables or disables a wireless network under PROTECT > Wireless > Wireless networks
        using the Sophos Firewall XML API. This is the only way to change the enabled state
        of a network; the flag sent with a create or update request on the network itself is
        ignored by the firewall. The cmdlet looks the network up first and throws if it does
        not exist. It needs an open connection from Connect-SfosFirewall, or the connection
        parameters supplied directly, and an account with administrative permission.

        Disabling a network stops its SSID from being broadcast and disconnects every client
        associated with it. The definition of the network is kept, so the change can be
        reversed by enabling it again. Preview the call with -WhatIf. The firewall applies
        the change immediately; no separate commit or reload is required.

        The request addresses the network by its hardware name, which the cmdlet resolves
        from the name it is given. Sent with the name, the firewall answers 526 and changes
        nothing.

        .PARAMETER Name
        Required. Name of the wireless network, not its hardware name; the cmdlet looks the
        hardware name up itself. Accepts pipeline input by value or by property name, so
        Get-SfosWirelessNetwork or Get-SfosWirelessNetworkStatus can be piped into this
        cmdlet.

        .PARAMETER Status
        Required. 'Enable' starts broadcasting the network, 'Disable' stops it.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosWirelessNetworkStatus.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the network does not exist
        or the firewall rejects the request.

        .EXAMPLE
        Set-SfosWirelessNetworkStatus -Name 'Guest' -Status Disable -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosWirelessNetworkStatus -Name 'Guest' -Status Disable

        Stops the guest network from being broadcast, keeping its definition.

        .EXAMPLE
        Get-SfosWirelessNetwork -NameLike 'Guest' | Set-SfosWirelessNetworkStatus -Status Enable

        Reads the matching network and switches it back on through the pipeline.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/updatewlnetstatus/operations/Enable-DisableWirelessNetwork.html

        .LINK
        Get-SfosWirelessNetworkStatus
#>
function Set-SfosWirelessNetworkStatus {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 58)]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateSet('Enable', 'Disable')]
        [string]$Status,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $existing = @(Get-SfosWirelessNetworkStatus -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The WirelessNetworkStatus entry for the wireless network '$Name' was not found."
        }

        if (-not $PSCmdlet.ShouldProcess("WirelessNetworkStatus '$Name' on $($params.Firewall)", "Set to $Status")) {
            return
        }

        # The Name element of this entity carries the hardware name of the network. Sent with
        # the network name instead, the request answers 526 and changes nothing.
        $nameEsc = ConvertTo-SfosXmlEscaped -Text ([string]$existing[0].HardwareName)

        $inner = @"
<Set operation="update">
  <WirelessNetworkStatus>
    <Name>$nameEsc</Name>
    <Status>$Status</Status>
  </WirelessNetworkStatus>
</Set>
"@

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to update WirelessNetworkStatus for the wireless network '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessNetworkStatus' -Action 'update' -Target $Name
    }
}

#endregion

#region WirelessGrouping

<#
        .SYNOPSIS
        Retrieves the access point groups configured on a Sophos Firewall.

        .DESCRIPTION
        Retrieves the access point groups defined under PROTECT > Wireless > Wireless
        grouping. A group ties a set of wireless networks to a set of access points, so the
        same SSIDs can be published by several devices at once. Use this cmdlet to review
        which networks a group publishes before changing it. Returns PowerShell objects by
        default; use -AsXml for the raw XML nodes. The cmdlet only reads and requires an open
        connection from Connect-SfosFirewall, or the connection parameters supplied directly.

        The name filter is applied on the firewall and again locally, using a substring
        comparison in both places; an asterisk is not a wildcard.

        The firewall stores the members of a group as hardware names. The cmdlet reads the
        wireless networks as well and reports the network names instead, which costs a second
        request per call; a member with no matching network is reported unchanged.

        .PARAMETER NameLike
        Optional. Returns only groups whose name contains this text. If omitted, all groups
        are returned.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML nodes sent by the firewall instead of PowerShell
        objects. The same filter applies, so both forms return the same set.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per access point group with
        the properties Name, NetworkList, VLANTagging, APVLANID and AccessPointList. Both
        lists are always an array, empty when the group has no member of that kind. Returns
        System.Xml.XmlElement when -AsXml is used, and an empty array when no group matches.

        .EXAMPLE
        Get-SfosWirelessGrouping

        Lists every access point group on the firewall.

        .EXAMPLE
        Get-SfosWirelessGrouping -NameLike 'Default' | Select-Object Name, NetworkList

        Shows which wireless networks the matching group publishes.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessgrouping/wirelessgrouping.html

        .LINK
        New-SfosWirelessGrouping
#>
function Get-SfosWirelessGrouping {
    [CmdletBinding()]
    param(
        [string]$NameLike,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $filterXml = ''
    if ($NameLike) {
        $nameLikeEsc = ConvertTo-SfosXmlEscaped -Text $NameLike
        $filterXml = ('<Filter><key name="Name" criteria="like">{0}</key></Filter>' -f $nameLikeEsc)
    }

    $inner = @"
<Get>
  <WirelessGrouping>
    $filterXml
  </WirelessGrouping>
</Get>
"@

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve WirelessGrouping objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessGrouping' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/WirelessGrouping[Name]' | ForEach-Object -Process { $_.Node }

    # The member list holds hardware names. They are translated back so the whole module
    # speaks the network name; a member with no matching network is passed through unchanged.
    $nameMap = Get-SfosWirelessNetworkNameMap -Params $params

    $objects = foreach ($node in @($nodes)) {
        $networkNodes = @($node.SelectNodes('WirelessNetworks/Network'))
        $accessPointNodes = @($node.SelectNodes('AccessPoints/AccessPoint'))

        [PSCustomObject]@{
            Name            = [string]$node.Name
            NetworkList     = @($networkNodes | ForEach-Object -Process {
                    $memberName = [string]$_.InnerText
                    if ($nameMap.ToName.ContainsKey($memberName)) { $nameMap.ToName[$memberName] } else { $memberName }
                })
            VLANTagging     = [string]$node.VLANTagging
            APVLANID        = [string]$node.APVLANID
            AccessPointList = @($accessPointNodes | ForEach-Object -Process { [string]$_.InnerText })
        }
    }

    $objects = @($objects)
    if ($NameLike) {
        $objects = @($objects | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }

    if ($AsXml) {
        $keptNames = @($objects | ForEach-Object -Process { $_.Name })
        return @($nodes | Where-Object -FilterScript { $keptNames -contains $_.Name })
    }

    return $objects
}

<#
        .SYNOPSIS
        Creates an access point group on a Sophos Firewall.

        .DESCRIPTION
        Creates an access point group under PROTECT > Wireless > Wireless grouping using the
        Sophos Firewall XML API. Use this cmdlet to publish the same set of wireless networks
        from several access points without configuring each device separately. It needs an
        open connection from Connect-SfosFirewall, or the connection parameters supplied
        directly, and an account with administrative permission.

        Assigning an access point to a group replaces the network assignment the device had
        before, so the SSIDs it broadcasts change as soon as the group is created. Preview
        the call with -WhatIf. The firewall applies the change immediately; no separate
        commit or reload is required.

        .PARAMETER Name
        Required. Name of the access point group.

        .PARAMETER Network
        Optional. Names of the wireless networks the group publishes. Each name must belong
        to an existing wireless network; the cmdlet resolves it to the hardware name the
        firewall stores in a group. If omitted, the group is created without networks.

        .PARAMETER VLANTagging
        Optional. 'Enable' connects the access points of the group to an existing VLAN
        Ethernet interface and requires -APVLANID. Default 'Disable'.

        .PARAMETER APVLANID
        Required for -VLANTagging Enable, ignored otherwise. VLAN ID between 1 and 4094 the
        access points use to reach the appliance.

        .PARAMETER AccessPoint
        Optional. Labels of the access points that belong to the group, in the form the
        firewall reports them. If omitted, the group is created without access points.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        request.

        .EXAMPLE
        New-SfosWirelessGrouping -Name 'BranchOffice' -Network 'Staff', 'Guest' -WhatIf

        Shows what the call would create without sending it to the firewall.

        .EXAMPLE
        New-SfosWirelessGrouping -Name 'BranchOffice' -Network 'Staff', 'Guest'

        Creates a group that publishes the staff and guest networks.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessgrouping/operations/AddanAccessPointGroup%26UpdateanAccessPointGroup.html

        .LINK
        Get-SfosWirelessGrouping

        .LINK
        Add-SfosWirelessGroupingMember
#>
function New-SfosWirelessGrouping {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateLength(1, 60)]
        [string]$Name,

        [string[]]$Network,

        [ValidateSet('Enable', 'Disable')]
        [string]$VLANTagging = 'Disable',

        [ValidateRange(1, 4094)]
        [int]$APVLANID,

        [string[]]$AccessPoint,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    if ($VLANTagging -eq 'Enable' -and -not $PSBoundParameters.ContainsKey('APVLANID')) {
        throw "The WirelessGrouping object '$Name' cannot be created: -VLANTagging Enable requires -APVLANID."
    }

    if (-not $PSCmdlet.ShouldProcess("WirelessGrouping '$Name' on $($params.Firewall)", 'Create')) {
        return
    }

    $vlanId = ''
    if ($PSBoundParameters.ContainsKey('APVLANID')) { $vlanId = [string]$APVLANID }

    # A group refers to its member networks by hardware name.
    $networkOnWire = ConvertTo-SfosWirelessNetworkHardwareName -Params $params -Name @($Network)

    $inner = New-SfosWirelessGroupingXml -Operation 'add' -Name $Name -Network $networkOnWire `
        -VLANTagging $VLANTagging -APVLANID $vlanId -AccessPoint @($AccessPoint)

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to create WirelessGrouping object '$Name': $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessGrouping' -Action 'create' -Target $Name
}

<#
        .SYNOPSIS
        Builds the inner XML for an access point group create or update request. Internal
        helper, not exported.

        .DESCRIPTION
        Shared by New-SfosWirelessGrouping and Set-SfosWirelessGrouping so both send the same
        element order and the same conditional fields.

        .PARAMETER Operation
        Required. 'add' or 'update'.

        .PARAMETER Name
        Required. Name of the group.

        .PARAMETER Network
        Optional. Hardware names of the wireless networks; the wrapper is omitted when the
        array is empty.

        .PARAMETER VLANTagging
        Required. VLAN tagging flag.

        .PARAMETER APVLANID
        Optional. VLAN ID as a string, emitted only when VLAN tagging is enabled.

        .PARAMETER AccessPoint
        Optional. Access point labels; the wrapper is omitted when the array is empty.
#>
function New-SfosWirelessGroupingXml {
    # This function builds a string in memory and sends nothing, so it changes no state and
    # needs no ShouldProcess. It is not exported.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an XML string in memory; performs no API call and changes no state.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][ValidateSet('add', 'update')][string]$Operation,
        [Parameter(Mandatory)][string]$Name,
        [AllowEmptyCollection()][string[]]$Network,
        [Parameter(Mandatory)][string]$VLANTagging,
        [AllowEmptyString()][string]$APVLANID,
        [AllowEmptyCollection()][string[]]$AccessPoint
    )

    $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

    # Where-Object, not just @(): an unbound [string[]] arrives as $null, and @($null) is a
    # one-element array holding $null, which would put an empty <Network/> on the wire.
    $networkList = @($Network | Where-Object { $_ })
    $accessPointList = @($AccessPoint | Where-Object { $_ })

    $networkXml = ''
    if ($networkList.Count -gt 0) {
        $items = foreach ($item in $networkList) {
            '<Network>{0}</Network>' -f (ConvertTo-SfosXmlEscaped -Text $item)
        }
        $networkXml = "    <WirelessNetworks>$($items -join '')</WirelessNetworks>"
    }

    $accessPointXml = ''
    if ($accessPointList.Count -gt 0) {
        $items = foreach ($item in $accessPointList) {
            '<AccessPoint>{0}</AccessPoint>' -f (ConvertTo-SfosXmlEscaped -Text $item)
        }
        $accessPointXml = "    <AccessPoints>$($items -join '')</AccessPoints>"
    }

    $vlanIdXml = ''
    if ($VLANTagging -eq 'Enable' -and $APVLANID) {
        $vlanIdXml = '    <APVLANID>{0}</APVLANID>' -f (ConvertTo-SfosXmlEscaped -Text $APVLANID)
    }

    return @"
<Set operation="$Operation">
  <WirelessGrouping>
    <Name>$nameEsc</Name>
$networkXml
    <VLANTagging>$VLANTagging</VLANTagging>
$vlanIdXml
$accessPointXml
  </WirelessGrouping>
</Set>
"@
}

<#
        .SYNOPSIS
        Updates an access point group on a Sophos Firewall.

        .DESCRIPTION
        Updates an access point group under PROTECT > Wireless > Wireless grouping using the
        Sophos Firewall XML API. The cmdlet reads the current group first and writes the
        complete object back, overriding only the fields the caller passed explicitly; every
        other field keeps its value on the firewall. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with administrative permission.

        -Network and -AccessPoint replace the corresponding list in full. To add or remove a
        single wireless network, use Add-SfosWirelessGroupingMember or
        Remove-SfosWirelessGroupingMember instead. Changing the networks of a group changes
        the SSIDs its access points broadcast as soon as the call completes; preview it with
        -WhatIf.

        .PARAMETER Name
        Required. Name of the group to update. Accepts pipeline input by value or by property
        name, so Get-SfosWirelessGrouping can be piped into this cmdlet.

        .PARAMETER Network
        Optional. Complete replacement list of wireless network names, resolved to the
        hardware names the firewall stores. If omitted, the existing list is kept. Pass an
        empty array to remove every network from the group.

        .PARAMETER VLANTagging
        Optional. 'Enable' or 'Disable'. If omitted, the existing value is kept. 'Enable'
        requires an APVLANID, either passed here or already stored on the firewall.

        .PARAMETER APVLANID
        Optional. VLAN ID between 1 and 4094. If omitted, the existing value is kept.

        .PARAMETER AccessPoint
        Optional. Complete replacement list of access point labels. If omitted, the existing
        list is kept; see the notes.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosWirelessGrouping.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the group does not exist or
        the firewall rejects the update.

        .NOTES
        The access point membership of a group is read back from the group object and written
        back unchanged, but that path could not be confirmed against an appliance with access
        points attached. Check the membership of a group in the web console after updating a
        group that has access points assigned to it.

        .EXAMPLE
        Set-SfosWirelessGrouping -Name 'BranchOffice' -VLANTagging Disable -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosWirelessGrouping -Name 'BranchOffice' -Network 'Staff'

        Replaces the network list of the group so that it publishes the staff network only.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessgrouping/operations/AddanAccessPointGroup%26UpdateanAccessPointGroup.html

        .LINK
        Get-SfosWirelessGrouping

        .LINK
        Add-SfosWirelessGroupingMember
#>
function Set-SfosWirelessGrouping {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [string]$Name,

        [AllowEmptyCollection()]
        [string[]]$Network,

        [ValidateSet('Enable', 'Disable')]
        [string]$VLANTagging,

        [ValidateRange(1, 4094)]
        [int]$APVLANID,

        [AllowEmptyCollection()]
        [string[]]$AccessPoint,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $bp = $PSBoundParameters

        $existing = @(Get-SfosWirelessGrouping -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The WirelessGrouping object '$Name' was not found."
        }
        $current = $existing[0]

        # @() wraps the whole if/else: a one-element array from a branch unrolls to a scalar
        # on assignment.
        $targetNetwork = @(if ($bp.ContainsKey('Network')) { $Network } else { $current.NetworkList })
        $targetAccessPoint = @(if ($bp.ContainsKey('AccessPoint')) { $AccessPoint } else { $current.AccessPointList })
        $targetVLANTagging = if ($bp.ContainsKey('VLANTagging')) { $VLANTagging } else { [string]$current.VLANTagging }
        $targetAPVLANID = if ($bp.ContainsKey('APVLANID')) { [string]$APVLANID } else { [string]$current.APVLANID }

        if (-not $targetVLANTagging) { $targetVLANTagging = 'Disable' }

        if ($targetVLANTagging -eq 'Enable' -and -not $targetAPVLANID) {
            throw "The WirelessGrouping object '$Name' cannot be updated: VLAN tagging requires -APVLANID, and the firewall has no value stored for it."
        }

        if (-not $PSCmdlet.ShouldProcess("WirelessGrouping '$Name' on $($params.Firewall)", 'Update')) {
            return
        }

        # A group refers to its member networks by hardware name.
        $networkOnWire = ConvertTo-SfosWirelessNetworkHardwareName -Params $params -Name $targetNetwork

        $inner = New-SfosWirelessGroupingXml -Operation 'update' -Name $Name -Network $networkOnWire `
            -VLANTagging $targetVLANTagging -APVLANID $targetAPVLANID -AccessPoint $targetAccessPoint

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to update WirelessGrouping object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessGrouping' -Action 'update' -Target $Name
    }
}

<#
        .SYNOPSIS
        Removes an access point group from a Sophos Firewall.

        .DESCRIPTION
        Deletes an access point group under PROTECT > Wireless > Wireless grouping using the
        Sophos Firewall XML API. The cmdlet looks the group up first and throws if it does
        not exist, and reads the object back afterwards to confirm that it is gone. It needs
        an open connection from Connect-SfosFirewall, or the connection parameters supplied
        directly, and an account with administrative permission.

        Deleting a group removes the network assignment its access points inherited from it,
        so those devices stop broadcasting the group's SSIDs. Preview the call with -WhatIf.

        .PARAMETER Name
        Required. Name of the group to delete. Accepts pipeline input by value or by property
        name, so Get-SfosWirelessGrouping can be piped into this cmdlet.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosWirelessGrouping.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the group does not exist, if
        the firewall rejects the request, or if the group is still present afterwards.

        .EXAMPLE
        Remove-SfosWirelessGrouping -Name 'BranchOffice' -WhatIf

        Shows what the call would delete without sending it to the firewall.

        .EXAMPLE
        Remove-SfosWirelessGrouping -Name 'BranchOffice'

        Deletes the group and confirms that it is gone.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessgrouping/wirelessgrouping.html

        .LINK
        Get-SfosWirelessGrouping
#>
function Remove-SfosWirelessGrouping {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [string]$Name,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $existing = @(Get-SfosWirelessGrouping -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The WirelessGrouping object '$Name' was not found."
        }

        if (-not $PSCmdlet.ShouldProcess("WirelessGrouping '$Name' on $($params.Firewall)", 'Remove')) {
            return
        }

        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $inner = @"
<Remove>
  <WirelessGrouping>
    <Name>$nameEsc</Name>
  </WirelessGrouping>
</Remove>
"@

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to remove WirelessGrouping object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessGrouping' -Action 'remove' -Target $Name

        $stillThere = @(Get-SfosWirelessGrouping -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($stillThere.Count -gt 0) {
            throw "The firewall reported success but the WirelessGrouping object '$Name' is still present."
        }
    }
}

<#
        .SYNOPSIS
        Adds wireless networks to an access point group on a Sophos Firewall.

        .DESCRIPTION
        Adds one or more wireless networks to the network list of an access point group under
        PROTECT > Wireless > Wireless grouping. The cmdlet reads the group first and writes
        the complete object back with the new networks appended, so the members already in
        the group are preserved. It needs an open connection from Connect-SfosFirewall, or
        the connection parameters supplied directly, and an account with administrative
        permission.

        The access points of the group start broadcasting the added SSIDs as soon as the call
        completes. Preview it with -WhatIf. Names that are already in the group are ignored.

        .PARAMETER Name
        Required. Name of the access point group.

        .PARAMETER Network
        Required. Names of the wireless networks to add. Each name must belong to an existing
        wireless network; the cmdlet resolves it to the hardware name the firewall stores in
        a group.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosWirelessGrouping.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the group does not exist or
        the firewall rejects the update.

        .EXAMPLE
        Add-SfosWirelessGroupingMember -Name 'BranchOffice' -Network 'Guest' -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Add-SfosWirelessGroupingMember -Name 'BranchOffice' -Network 'Guest'

        Adds the guest network to the group, keeping the networks already assigned to it.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessgrouping/operations/AddanAccessPointGroup%26UpdateanAccessPointGroup.html

        .LINK
        Get-SfosWirelessGrouping

        .LINK
        Remove-SfosWirelessGroupingMember
#>
function Add-SfosWirelessGroupingMember {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [string]$Name,

        [Parameter(Mandatory)]
        [string[]]$Network,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $existing = @(Get-SfosWirelessGrouping -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The WirelessGrouping object '$Name' was not found."
        }

        $currentNetworks = @($existing[0].NetworkList)
        $toAdd = @($Network | Where-Object -FilterScript { $currentNetworks -notcontains $_ })

        if ($toAdd.Count -eq 0) {
            Write-Verbose "Every wireless network named is already a member of the WirelessGrouping object '$Name'."
            return
        }

        if (-not $PSCmdlet.ShouldProcess("WirelessGrouping '$Name' on $($params.Firewall)", "Add wireless network(s) $($toAdd -join ', ')")) {
            return
        }

        $newList = @($currentNetworks + $toAdd)

        Set-SfosWirelessGrouping -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -SkipCertificateCheck:$params.SkipCertificateCheck `
            -Name $Name `
            -Network $newList `
            -Confirm:$false
    }
}

<#
        .SYNOPSIS
        Removes wireless networks from an access point group on a Sophos Firewall.

        .DESCRIPTION
        Removes one or more wireless networks from the network list of an access point group
        under PROTECT > Wireless > Wireless grouping. The cmdlet reads the group first,
        throws if a named network is not a member, writes the complete object back without
        the removed networks, and reads the group back afterwards to confirm that they are
        gone. It needs an open connection from Connect-SfosFirewall, or the connection
        parameters supplied directly, and an account with administrative permission.

        The access points of the group stop broadcasting the removed SSIDs as soon as the
        call completes. Preview it with -WhatIf.

        .PARAMETER Name
        Required. Name of the access point group.

        .PARAMETER Network
        Required. Names of the wireless networks to remove from the group. The networks
        themselves are not deleted.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosWirelessGrouping.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the group does not exist, if
        a named network is not a member, or if a network is still a member afterwards.

        .EXAMPLE
        Remove-SfosWirelessGroupingMember -Name 'BranchOffice' -Network 'Guest' -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Remove-SfosWirelessGroupingMember -Name 'BranchOffice' -Network 'Guest'

        Removes the guest network from the group and confirms that it is no longer a member.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessgrouping/operations/AddanAccessPointGroup%26UpdateanAccessPointGroup.html

        .LINK
        Get-SfosWirelessGrouping

        .LINK
        Add-SfosWirelessGroupingMember
#>
function Remove-SfosWirelessGroupingMember {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [string]$Name,

        [Parameter(Mandatory)]
        [string[]]$Network,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $existing = @(Get-SfosWirelessGrouping -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The WirelessGrouping object '$Name' was not found."
        }

        $currentNetworks = @($existing[0].NetworkList)
        $missing = @($Network | Where-Object -FilterScript { $currentNetworks -notcontains $_ })
        if ($missing.Count -gt 0) {
            throw "The WirelessGrouping object '$Name' does not contain the wireless network(s) $($missing -join ', ')."
        }

        if (-not $PSCmdlet.ShouldProcess("WirelessGrouping '$Name' on $($params.Firewall)", "Remove wireless network(s) $($Network -join ', ')")) {
            return
        }

        $newList = @($currentNetworks | Where-Object -FilterScript { $Network -notcontains $_ })

        Set-SfosWirelessGrouping -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -SkipCertificateCheck:$params.SkipCertificateCheck `
            -Name $Name `
            -Network $newList `
            -Confirm:$false

        # Read back and throw rather than trust the firewall's status: a member list that
        # silently refuses to shrink would otherwise report success and change nothing.
        $after = @(Get-SfosWirelessGrouping -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        $stillThere = @(@($after[0].NetworkList) | Where-Object -FilterScript { $Network -contains $_ })
        if ($stillThere.Count -gt 0) {
            throw "The firewall reported success but the WirelessGrouping object '$Name' still contains the wireless network(s) $($stillThere -join ', ')."
        }
    }
}

#endregion

#region Hotspot

<#
        .SYNOPSIS
        Retrieves the hotspots configured on a Sophos Firewall.

        .DESCRIPTION
        Retrieves the hotspots defined under PROTECT > Wireless > Hotspots. A hotspot puts a
        captive portal in front of the interfaces assigned to it, so clients have to accept
        terms of use, enter a daily password or redeem a voucher before they reach the
        network. Use this cmdlet to review the portal configuration of an interface before
        changing it. Returns PowerShell objects by default; use -AsXml for the raw XML nodes.
        The cmdlet only reads and requires an open connection from Connect-SfosFirewall, or
        the connection parameters supplied directly.

        The name filter is applied on the firewall and again locally, using a substring
        comparison in both places; an asterisk is not a wildcard.

        .PARAMETER NameLike
        Optional. Returns only hotspots whose name contains this text. If omitted, all
        hotspots are returned.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML nodes sent by the firewall instead of PowerShell
        objects. The same filter applies, so both forms return the same set.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per hotspot with the
        properties Name, Description, InterfaceList, UserList, ApplicationFilterPolicy,
        WebFilterPolicy, IPSPolicy, QoSPolicy, RedirectHTTPS, HostnameType, Hostname,
        HotspotType, SessionExpiry, TermsOfUse, TermsAcceptance, PasswordCreationTime, Email,
        SynchronizePSK, VoucherList, DevicePerVoucher, RedirectURL, URL, RestoreDefault,
        CustomizationType, ScaleLogo, Title and CustomText. InterfaceList, UserList and
        VoucherList are always an array. Returns System.Xml.XmlElement when -AsXml is used,
        and an empty array when no hotspot matches.

        .NOTES
        The firewall omits the fields that do not apply to the hotspot's type, so a hotspot
        of type TermsOfUseAcceptance returns no password or voucher fields, and no
        administrative user list either - that type does not use one.

        The interface list holds the hardware name of a wireless network. The cmdlet reads
        the wireless networks as well and reports the network name instead, which costs a
        second request per call; an interface that is not a wireless network is reported
        unchanged.

        The login page customization fields - CustomizationType, ScaleLogo, Title and
        CustomText - are read only here: no cmdlet in this module switches customization on,
        because the appliance offers no way to read the uploaded page assets back. Should the
        firewall answer this read with a file archive rather than XML, the cmdlet says so
        instead of failing on the XML conversion.

        .EXAMPLE
        Get-SfosHotspot

        Lists every hotspot on the firewall.

        .EXAMPLE
        Get-SfosHotspot | Format-Table Name, HotspotType, InterfaceList, SessionExpiry

        Produces a short overview of which interfaces are behind a captive portal and how the
        portal authenticates.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpot/HotSpot.html

        .LINK
        New-SfosHotspot
#>
function Get-SfosHotspot {
    [CmdletBinding()]
    param(
        [string]$NameLike,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $filterXml = ''
    if ($NameLike) {
        $nameLikeEsc = ConvertTo-SfosXmlEscaped -Text $NameLike
        $filterXml = ('<Filter><key name="Name" criteria="like">{0}</key></Filter>' -f $nameLikeEsc)
    }

    $inner = @"
<Get>
  <Hotspot>
    $filterXml
  </Hotspot>
</Get>
"@

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve Hotspot objects: $($_.Exception.Message)"
    }

    # Entities whose configuration includes uploaded files answer with a tar archive rather
    # than XML. Say so rather than failing on the XML cast.
    if ($response.Content -isnot [string]) {
        throw 'Failed to retrieve Hotspot objects: the firewall answered with a file archive instead of XML, so no hotspot can be read through the API in its current state.'
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'Hotspot' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/Hotspot[Name]' | ForEach-Object -Process { $_.Node }

    # The interface list holds the hardware name of a wireless network. It is translated back
    # so the whole module speaks the network name; any other interface passes through.
    $nameMap = Get-SfosWirelessNetworkNameMap -Params $params

    $objects = foreach ($node in @($nodes)) {
        $interfaceNodes = @($node.SelectNodes('Interfaces/Interface'))
        $voucherNodes = @($node.SelectNodes('Vouchers/Voucher'))
        $userNodes = @($node.SelectNodes('Users/User'))

        [PSCustomObject]@{
            Name                    = [string]$node.Name
            Description             = [string]$node.Description
            InterfaceList           = @($interfaceNodes | ForEach-Object -Process {
                    $interfaceName = [string]$_.InnerText
                    if ($nameMap.ToName.ContainsKey($interfaceName)) { $nameMap.ToName[$interfaceName] } else { $interfaceName }
                })
            UserList                = @($userNodes | ForEach-Object -Process { [string]$_.InnerText })
            ApplicationFilterPolicy = [string]$node.ApplicationFilterPolicy
            WebFilterPolicy         = [string]$node.WebFilterPolicy
            IPSPolicy               = [string]$node.IPSPolicy
            QoSPolicy               = [string]$node.QoSPolicy
            RedirectHTTPS           = [string]$node.RedirectHTTPS
            HostnameType            = [string]$node.HostnameType
            Hostname                = [string]$node.Hostname
            HotspotType             = [string]$node.HotspotType
            SessionExpiry           = [string]$node.SessionExpiry
            TermsOfUse              = [string]$node.TermsOfUse
            TermsAcceptance         = [string]$node.TermsAcceptance
            PasswordCreationTime    = [string]$node.PasswordCreationTime
            Email                   = [string]$node.Email
            SynchronizePSK          = [string]$node.SynchronizePSK
            VoucherList             = @($voucherNodes | ForEach-Object -Process { [string]$_.InnerText })
            DevicePerVoucher        = [string]$node.DevicePerVoucher
            RedirectURL             = [string]$node.RedirectURL
            URL                     = [string]$node.URL
            RestoreDefault          = [string]$node.RestoreDefault
            CustomizationType       = [string]$node.CustomizationType
            ScaleLogo               = [string]$node.ScaleLogo
            Title                   = [string]$node.Title
            CustomText              = [string]$node.CustomText
        }
    }

    $objects = @($objects)
    if ($NameLike) {
        $objects = @($objects | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }

    if ($AsXml) {
        $keptNames = @($objects | ForEach-Object -Process { $_.Name })
        return @($nodes | Where-Object -FilterScript { $keptNames -contains $_.Name })
    }

    return $objects
}

<#
        .SYNOPSIS
        Builds the inner XML for a hotspot create or update request. Internal helper, not
        exported.

        .DESCRIPTION
        Shared by New-SfosHotspot and Set-SfosHotspot so both send the same element order and
        the same conditional fields. Only the fields that apply to the chosen hotspot type
        and customization mode are emitted.

        .PARAMETER Operation
        Required. 'add' or 'update'.

        .PARAMETER Name
        Required. Name of the hotspot.

        .PARAMETER Description
        Optional. Free-text description.

        .PARAMETER AutoFirewallRule
        Optional. Automatic firewall rule flag; omitted when empty.

        .PARAMETER Interface
        Required. Interface names the hotspot is placed in front of, a wireless network by
        its hardware name.

        .PARAMETER User
        Optional. Administrative user names for the hotspot; the wrapper is omitted when the
        list is empty.

        .PARAMETER ApplicationFilterPolicy
        Optional. Application filter policy name.

        .PARAMETER WebFilterPolicy
        Optional. Web filter policy name.

        .PARAMETER IPSPolicy
        Optional. Intrusion prevention policy name.

        .PARAMETER QoSPolicy
        Optional. Traffic shaping policy name.

        .PARAMETER RedirectHTTPS
        Required. HTTPS redirect flag.

        .PARAMETER HostnameType
        Required. Hostname type of the portal.

        .PARAMETER Hostname
        Optional. Custom hostname, emitted only for HostnameType 'Custom hostname'.

        .PARAMETER HotspotType
        Required. Authentication type of the portal.

        .PARAMETER SessionExpiry
        Optional. Session lifetime, emitted only for HotspotType TermsOfUseAcceptance.

        .PARAMETER TermsOfUse
        Optional. Terms of use text.

        .PARAMETER TermsAcceptance
        Optional. Terms acceptance flag, emitted for the password and voucher types.

        .PARAMETER PasswordCreationTime
        Optional. Daily password creation time, emitted only for HotspotType
        PasswordofTheDay.

        .PARAMETER Email
        Optional. Recipient of the daily password.

        .PARAMETER SynchronizePSK
        Optional. Wireless pre-shared key synchronization flag.

        .PARAMETER Voucher
        Optional. Voucher definition names, emitted only for HotspotType Voucher.

        .PARAMETER DevicePerVoucher
        Optional. Number of devices per voucher.

        .PARAMETER RedirectURL
        Required. Post-login redirect flag.

        .PARAMETER URL
        Optional. Redirect target, emitted only when the redirect is enabled.
#>
function New-SfosHotspotXml {
    # PSAvoidUsingUsernameAndPasswordParams/PSAvoidUsingPlainTextForPassword are false
    # positives: -PasswordCreationTime is the hour of the day at which the firewall generates
    # the password of the day, not a credential.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PasswordCreationTime')]
    # This function builds a string in memory and sends nothing, so it changes no state and
    # needs no ShouldProcess. It is not exported.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an XML string in memory; performs no API call and changes no state.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][ValidateSet('add', 'update')][string]$Operation,
        [Parameter(Mandatory)][string]$Name,
        [AllowEmptyString()][string]$Description,
        [AllowEmptyString()][string]$AutoFirewallRule,
        [Parameter(Mandatory)][string[]]$Interface,
        [AllowEmptyCollection()][string[]]$User,
        [AllowEmptyString()][string]$ApplicationFilterPolicy,
        [AllowEmptyString()][string]$WebFilterPolicy,
        [AllowEmptyString()][string]$IPSPolicy,
        [AllowEmptyString()][string]$QoSPolicy,
        [Parameter(Mandatory)][string]$RedirectHTTPS,
        [Parameter(Mandatory)][string]$HostnameType,
        [AllowEmptyString()][string]$Hostname,
        [Parameter(Mandatory)][string]$HotspotType,
        [AllowEmptyString()][string]$SessionExpiry,
        [AllowEmptyString()][string]$TermsOfUse,
        [AllowEmptyString()][string]$TermsAcceptance,
        [AllowEmptyString()][string]$PasswordCreationTime,
        [AllowEmptyString()][string]$Email,
        [AllowEmptyString()][string]$SynchronizePSK,
        [AllowEmptyCollection()][string[]]$Voucher,
        [AllowEmptyString()][string]$DevicePerVoucher,
        [Parameter(Mandatory)][string]$RedirectURL,
        [AllowEmptyString()][string]$URL
    )

    # Where-Object, not just @(): an unbound [string[]] arrives as $null, and @($null) is a
    # one-element array holding $null, which would put an empty <User/> or <Voucher/> on the
    # wire.
    $interfaceList = @($Interface | Where-Object { $_ })
    $userList = @($User | Where-Object { $_ })
    $voucherList = @($Voucher | Where-Object { $_ })

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('    <Name>{0}</Name>' -f (ConvertTo-SfosXmlEscaped -Text $Name))
    $lines.Add('    <Description>{0}</Description>' -f (ConvertTo-SfosXmlEscaped -Text $Description))

    if ($AutoFirewallRule) {
        $lines.Add('    <AutoFirewallRule>{0}</AutoFirewallRule>' -f (ConvertTo-SfosXmlEscaped -Text $AutoFirewallRule))
    }

    $interfaceItems = foreach ($item in $interfaceList) {
        '<Interface>{0}</Interface>' -f (ConvertTo-SfosXmlEscaped -Text $item)
    }
    $lines.Add("    <Interfaces>$($interfaceItems -join '')</Interfaces>")

    # The wrapper is omitted for an empty list: a hotspot of type TermsOfUseAcceptance has
    # no administrative users, does not return the element, and accepts a write without it,
    # while the other two types require it.
    if ($userList.Count -gt 0) {
        $userItems = foreach ($item in $userList) {
            '<User>{0}</User>' -f (ConvertTo-SfosXmlEscaped -Text $item)
        }
        $lines.Add("    <Users>$($userItems -join '')</Users>")
    }

    foreach ($pair in @(
            @('ApplicationFilterPolicy', $ApplicationFilterPolicy),
            @('WebFilterPolicy', $WebFilterPolicy),
            @('IPSPolicy', $IPSPolicy),
            @('QoSPolicy', $QoSPolicy)
        )) {
        if ($pair[1]) {
            # The -f expression needs its own parentheses: inside a method call the comma
            # would separate arguments of Add() instead of the format operator's own.
            $lines.Add(('    <{0}>{1}</{0}>' -f $pair[0], (ConvertTo-SfosXmlEscaped -Text $pair[1])))
        }
    }

    $lines.Add('    <RedirectHTTPS>{0}</RedirectHTTPS>' -f (ConvertTo-SfosXmlEscaped -Text $RedirectHTTPS))
    $lines.Add('    <HostnameType>{0}</HostnameType>' -f (ConvertTo-SfosXmlEscaped -Text $HostnameType))
    if ($HostnameType -eq 'Custom hostname') {
        $lines.Add('    <Hostname>{0}</Hostname>' -f (ConvertTo-SfosXmlEscaped -Text $Hostname))
    }

    $lines.Add('    <HotspotType>{0}</HotspotType>' -f (ConvertTo-SfosXmlEscaped -Text $HotspotType))

    switch ($HotspotType) {
        'TermsOfUseAcceptance' {
            $lines.Add('    <SessionExpiry>{0}</SessionExpiry>' -f (ConvertTo-SfosXmlEscaped -Text $SessionExpiry))
            $lines.Add('    <TermsOfUse>{0}</TermsOfUse>' -f (ConvertTo-SfosXmlEscaped -Text $TermsOfUse))
        }
        'PasswordofTheDay' {
            $lines.Add('    <PasswordCreationTime>{0}</PasswordCreationTime>' -f (ConvertTo-SfosXmlEscaped -Text $PasswordCreationTime))
            if ($Email) {
                $lines.Add('    <Email>{0}</Email>' -f (ConvertTo-SfosXmlEscaped -Text $Email))
            }
            if ($SynchronizePSK) {
                $lines.Add('    <SynchronizePSK>{0}</SynchronizePSK>' -f (ConvertTo-SfosXmlEscaped -Text $SynchronizePSK))
            }
            $lines.Add('    <TermsAcceptance>{0}</TermsAcceptance>' -f (ConvertTo-SfosXmlEscaped -Text $TermsAcceptance))
            if ($TermsAcceptance -eq 'Enable') {
                $lines.Add('    <TermsOfUse>{0}</TermsOfUse>' -f (ConvertTo-SfosXmlEscaped -Text $TermsOfUse))
            }
        }
        'Voucher' {
            $voucherItems = foreach ($item in $voucherList) {
                '<Voucher>{0}</Voucher>' -f (ConvertTo-SfosXmlEscaped -Text $item)
            }
            $lines.Add("    <Vouchers>$($voucherItems -join '')</Vouchers>")
            if ($DevicePerVoucher) {
                $lines.Add('    <DevicePerVoucher>{0}</DevicePerVoucher>' -f (ConvertTo-SfosXmlEscaped -Text $DevicePerVoucher))
            }
            $lines.Add('    <TermsAcceptance>{0}</TermsAcceptance>' -f (ConvertTo-SfosXmlEscaped -Text $TermsAcceptance))
            if ($TermsAcceptance -eq 'Enable') {
                $lines.Add('    <TermsOfUse>{0}</TermsOfUse>' -f (ConvertTo-SfosXmlEscaped -Text $TermsOfUse))
            }
        }
    }

    $lines.Add('    <RedirectURL>{0}</RedirectURL>' -f (ConvertTo-SfosXmlEscaped -Text $RedirectURL))
    if ($RedirectURL -eq 'Enable') {
        $lines.Add('    <URL>{0}</URL>' -f (ConvertTo-SfosXmlEscaped -Text $URL))
    }

    # Always the standard login page. The customization fields are read back but the page
    # assets behind them are not, so switching customization on would leave no
    # read-modify-write path; this module never sends anything else.
    $lines.Add('    <RestoreDefault>Disable</RestoreDefault>')

    return @"
<Set operation="$Operation">
  <Hotspot>
$($lines -join "`n")
  </Hotspot>
</Set>
"@
}

<#
        .SYNOPSIS
        Creates a hotspot on a Sophos Firewall.

        .DESCRIPTION
        Creates a hotspot under PROTECT > Wireless > Hotspots using the Sophos Firewall XML
        API. Use this cmdlet to put a captive portal in front of one or more interfaces, so
        clients have to accept terms of use, enter the daily password or redeem a voucher
        before they reach the network. It needs an open connection from Connect-SfosFirewall,
        or the connection parameters supplied directly, and an account with administrative
        permission.

        The portal takes effect on the named interfaces as soon as the call completes: client
        traffic through them is intercepted until the client authenticates. Never point a
        hotspot at an interface that carries management or server traffic. Preview the call
        with -WhatIf. The firewall applies the change immediately; no separate commit or
        reload is required.

        -Interface expects the name of an object that carries the traffic, most commonly a
        wireless network in SeparateZone mode, not an interface literal such as a port name.

        .PARAMETER Name
        Required. Name of the hotspot, up to 40 characters.

        .PARAMETER Interface
        Required. Names of the interfaces the hotspot is placed in front of. A wireless
        network is named by its network name; the cmdlet resolves it to the hardware name the
        firewall expects here. Any other interface name is sent unchanged. An interface that
        already carries a hotspot is refused, because a hotspot needs one of its own.

        .PARAMETER User
        Required for -HotspotType PasswordofTheDay and Voucher, ignored otherwise. Names of
        the firewall users allowed to administer this hotspot, for example to read the daily
        password or print vouchers. A hotspot of type TermsOfUseAcceptance has no
        administrative users.

        .PARAMETER HotspotType
        Required. How clients authenticate: 'TermsOfUseAcceptance' asks them to accept the
        terms of use, 'PasswordofTheDay' asks for a password the firewall regenerates daily,
        'Voucher' asks for a voucher code.

        .PARAMETER Description
        Optional. Free-text description. If omitted, an empty description is stored.

        .PARAMETER SessionExpiry
        Required for -HotspotType TermsOfUseAcceptance, ignored otherwise. One of
        'After2hours', 'After6hours', 'After12hours', 'After24hours' or 'After1week'.

        .PARAMETER TermsOfUse
        Required for -HotspotType TermsOfUseAcceptance, and for the other types when
        -TermsAcceptance is Enable. Text shown to the client, up to 8192 characters.

        .PARAMETER TermsAcceptance
        Optional for -HotspotType PasswordofTheDay and Voucher, ignored otherwise. 'Enable'
        makes clients accept the terms of use as well. Default 'Disable'.

        .PARAMETER PasswordCreationTime
        Required for -HotspotType PasswordofTheDay, ignored otherwise. Full hour at which the
        firewall generates the new password, from '00:00' to '23:00'. The previous password
        becomes invalid at that moment and open sessions are cut off.

        .PARAMETER Email
        Optional for -HotspotType PasswordofTheDay, ignored otherwise. Address the new daily
        password is sent to.

        .PARAMETER SynchronizePSK
        Optional for -HotspotType PasswordofTheDay, ignored otherwise. 'Enable' copies the
        new daily password into the pre-shared key of the wireless network. Default is not to
        send the field.

        .PARAMETER Voucher
        Required for -HotspotType Voucher, ignored otherwise. Names of the voucher
        definitions clients may redeem.

        .PARAMETER DevicePerVoucher
        Optional for -HotspotType Voucher, ignored otherwise. How many devices may use one
        voucher during its lifetime: 'unlimited', '1', '2', '3', '4' or '5'.

        .PARAMETER AutoFirewallRule
        Optional. 'Enable' lets the firewall create a matching firewall rule for the hotspot
        traffic. Default 'Disable'. The firewall does not return this field, so it can only
        be set here at creation.

        .PARAMETER ApplicationFilterPolicy
        Optional. Name of an application filter policy applied to hotspot clients. If
        omitted, no policy is sent and the firewall applies its own default.

        .PARAMETER WebFilterPolicy
        Optional. Name of a web filter policy applied to hotspot clients.

        .PARAMETER IPSPolicy
        Optional. Name of an intrusion prevention policy applied to hotspot clients.

        .PARAMETER QoSPolicy
        Optional. Name of a traffic shaping policy applied to hotspot clients.

        .PARAMETER RedirectHTTPS
        Optional. 'Enable' sends clients to the portal over HTTPS. Default 'Disable'.

        .PARAMETER HostnameType
        Optional. 'None (IP Address)' presents the portal under the interface address,
        'Custom hostname' under the name given in -Hostname. Default 'None (IP Address)'.
        The value is a literal string including the spaces and parentheses.

        .PARAMETER Hostname
        Required for -HostnameType 'Custom hostname', ignored otherwise. Host name the portal
        is presented under.

        .PARAMETER RedirectURL
        Optional. 'Enable' sends the client to -URL after a successful login. Default
        'Disable'.

        .PARAMETER URL
        Required for -RedirectURL Enable, ignored otherwise. Address the client is sent to.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        request.

        .NOTES
        There is no parameter for login page customization, the logo, the HTML template, its
        referenced image and stylesheet files, or the voucher PDF layout. Those are file
        uploads and are configured in the web console. A hotspot created here always uses the
        standard login page, deliberately: the appliance returns no way to read an uploaded
        page asset back, so an update could not preserve one.

        .EXAMPLE
        New-SfosHotspot -Name 'GuestPortal' -Interface 'Guest' -HotspotType TermsOfUseAcceptance -SessionExpiry After24hours -TermsOfUse 'Guest network. Use is logged.' -WhatIf

        Shows what the call would create without sending it to the firewall.

        .EXAMPLE
        New-SfosHotspot -Name 'GuestPortal' -Interface 'Guest' -HotspotType TermsOfUseAcceptance -SessionExpiry After24hours -TermsOfUse 'Guest network. Use is logged.'

        Puts a terms-of-use portal in front of the guest network, with sessions expiring after
        a day.

        .EXAMPLE
        New-SfosHotspot -Name 'VoucherPortal' -Interface 'Guest' -User 'hotspot-admin' -HotspotType Voucher -Voucher '1 Day' -DevicePerVoucher 2 -TermsAcceptance Enable -TermsOfUse 'Redeem your voucher code.'

        Creates a voucher portal that accepts the named voucher definition on up to two
        devices per code.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpot/operations/AddHotspot%26UpdateHotspot.html

        .LINK
        Get-SfosHotspot

        .LINK
        Get-SfosVoucherDefinition
#>
function New-SfosHotspot {
    # PSAvoidUsingUsernameAndPasswordParams/PSAvoidUsingPlainTextForPassword are false
    # positives: -PasswordCreationTime is the hour of the day at which the firewall generates
    # the password of the day, not a credential, and the connection -Password parameter is
    # already a SecureString.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PasswordCreationTime')]
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateLength(1, 40)]
        [string]$Name,

        [Parameter(Mandatory)]
        [string[]]$Interface,

        [AllowEmptyCollection()]
        [string[]]$User,

        [Parameter(Mandatory)]
        [ValidateSet('TermsOfUseAcceptance', 'PasswordofTheDay', 'Voucher')]
        [string]$HotspotType,

        [string]$Description,

        [ValidateSet('After2hours', 'After6hours', 'After12hours', 'After24hours', 'After1week')]
        [string]$SessionExpiry,

        [ValidateLength(0, 8192)]
        [string]$TermsOfUse,

        [ValidateSet('Enable', 'Disable')]
        [string]$TermsAcceptance = 'Disable',

        [ValidateSet('00:00', '01:00', '02:00', '03:00', '04:00', '05:00', '06:00', '07:00',
            '08:00', '09:00', '10:00', '11:00', '12:00', '13:00', '14:00', '15:00', '16:00',
            '17:00', '18:00', '19:00', '20:00', '21:00', '22:00', '23:00')]
        [string]$PasswordCreationTime,

        [string]$Email,

        [ValidateSet('Enable', 'Disable')]
        [string]$SynchronizePSK,

        [string[]]$Voucher,

        [ValidateSet('unlimited', '1', '2', '3', '4', '5')]
        [string]$DevicePerVoucher,

        [ValidateSet('Enable', 'Disable')]
        [string]$AutoFirewallRule = 'Disable',

        [string]$ApplicationFilterPolicy,

        [string]$WebFilterPolicy,

        [string]$IPSPolicy,

        [string]$QoSPolicy,

        [ValidateSet('Enable', 'Disable')]
        [string]$RedirectHTTPS = 'Disable',

        [ValidateSet('None (IP Address)', 'Custom hostname')]
        [string]$HostnameType = 'None (IP Address)',

        [string]$Hostname,

        [ValidateSet('Enable', 'Disable')]
        [string]$RedirectURL = 'Disable',

        [string]$URL,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    Assert-SfosHotspotCombination -Name $Name -Verb 'created' -HotspotType $HotspotType `
        -SessionExpiry $SessionExpiry -TermsOfUse $TermsOfUse -TermsAcceptance $TermsAcceptance `
        -PasswordCreationTime $PasswordCreationTime -Voucher @($Voucher) `
        -HostnameType $HostnameType -Hostname $Hostname -RedirectURL $RedirectURL -URL $URL `
        -User @($User)

    if (-not $PSCmdlet.ShouldProcess("Hotspot '$Name' on $($params.Firewall)", 'Create')) {
        return
    }

    # A hotspot names a wireless network by its hardware name; any other interface name is
    # passed through unchanged.
    $interfaceOnWire = ConvertTo-SfosWirelessNetworkHardwareName -Params $params -Name @($Interface)

    $inner = New-SfosHotspotXml -Operation 'add' -Name $Name -Description $Description `
        -AutoFirewallRule $AutoFirewallRule -Interface $interfaceOnWire -User @($User) `
        -ApplicationFilterPolicy $ApplicationFilterPolicy -WebFilterPolicy $WebFilterPolicy `
        -IPSPolicy $IPSPolicy -QoSPolicy $QoSPolicy -RedirectHTTPS $RedirectHTTPS `
        -HostnameType $HostnameType -Hostname $Hostname -HotspotType $HotspotType `
        -SessionExpiry $SessionExpiry -TermsOfUse $TermsOfUse -TermsAcceptance $TermsAcceptance `
        -PasswordCreationTime $PasswordCreationTime -Email $Email -SynchronizePSK $SynchronizePSK `
        -Voucher @($Voucher) -DevicePerVoucher $DevicePerVoucher -RedirectURL $RedirectURL -URL $URL

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to create Hotspot object '$Name': $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'Hotspot' -Action 'create' -Target $Name
}

<#
        .SYNOPSIS
        Validates the conditional field combinations of a hotspot. Internal helper, not
        exported.

        .DESCRIPTION
        Checks the fields the firewall requires for the chosen hotspot type, hostname type,
        redirect setting and customization mode, and throws a message naming the hotspot and
        the missing field. Called by New-SfosHotspot and Set-SfosHotspot so both report the
        same problem the same way instead of relying on the firewall's field-level error.

        .PARAMETER Name
        Required. Name of the hotspot, used in the error message.

        .PARAMETER Verb
        Required. 'created' or 'updated', used in the error message.

        .PARAMETER HotspotType
        Required. Authentication type of the portal.

        .PARAMETER SessionExpiry
        Optional. Session lifetime.

        .PARAMETER TermsOfUse
        Optional. Terms of use text.

        .PARAMETER TermsAcceptance
        Optional. Terms acceptance flag.

        .PARAMETER PasswordCreationTime
        Optional. Daily password creation time.

        .PARAMETER Voucher
        Optional. Voucher definition names.

        .PARAMETER HostnameType
        Required. Hostname type of the portal.

        .PARAMETER Hostname
        Optional. Custom hostname.

        .PARAMETER RedirectURL
        Required. Post-login redirect flag.

        .PARAMETER URL
        Optional. Redirect target.

        .PARAMETER User
        Optional. Administrative user names.
#>
function Assert-SfosHotspotCombination {
    # PSAvoidUsingUsernameAndPasswordParams/PSAvoidUsingPlainTextForPassword are false
    # positives: -PasswordCreationTime is the hour of the day at which the firewall generates
    # the password of the day, not a credential.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PasswordCreationTime')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Verb,
        [Parameter(Mandatory)][string]$HotspotType,
        [AllowEmptyString()][string]$SessionExpiry,
        [AllowEmptyString()][string]$TermsOfUse,
        [AllowEmptyString()][string]$TermsAcceptance,
        [AllowEmptyString()][string]$PasswordCreationTime,
        [AllowEmptyCollection()][string[]]$Voucher,
        [Parameter(Mandatory)][string]$HostnameType,
        [AllowEmptyString()][string]$Hostname,
        [Parameter(Mandatory)][string]$RedirectURL,
        [AllowEmptyString()][string]$URL,
        [AllowEmptyCollection()][string[]]$User
    )

    # Where-Object, not just @(): an unbound [string[]] arrives as $null, and @($null) is a
    # one-element array holding $null - which reads as "one entry" and defeats every count
    # test below.
    $voucherList = @($Voucher | Where-Object { $_ })
    $userList = @($User | Where-Object { $_ })

    if ($HotspotType -eq 'TermsOfUseAcceptance') {
        if (-not $SessionExpiry) {
            throw "The Hotspot object '$Name' cannot be $($Verb): hotspot type TermsOfUseAcceptance requires -SessionExpiry."
        }
        if (-not $TermsOfUse) {
            throw "The Hotspot object '$Name' cannot be $($Verb): hotspot type TermsOfUseAcceptance requires -TermsOfUse."
        }
    }
    if ($HotspotType -eq 'PasswordofTheDay' -and -not $PasswordCreationTime) {
        throw "The Hotspot object '$Name' cannot be $($Verb): hotspot type PasswordofTheDay requires -PasswordCreationTime."
    }
    if ($HotspotType -eq 'Voucher' -and $voucherList.Count -eq 0) {
        throw "The Hotspot object '$Name' cannot be $($Verb): hotspot type Voucher requires -Voucher."
    }
    if ($HotspotType -ne 'TermsOfUseAcceptance' -and $TermsAcceptance -eq 'Enable' -and -not $TermsOfUse) {
        throw "The Hotspot object '$Name' cannot be $($Verb): -TermsAcceptance Enable requires -TermsOfUse."
    }
    if ($HostnameType -eq 'Custom hostname' -and -not $Hostname) {
        throw "The Hotspot object '$Name' cannot be $($Verb): -HostnameType 'Custom hostname' requires -Hostname."
    }
    if ($RedirectURL -eq 'Enable' -and -not $URL) {
        throw "The Hotspot object '$Name' cannot be $($Verb): -RedirectURL Enable requires -URL."
    }
    # TermsOfUseAcceptance neither returns nor requires an administrative user list; the
    # other two types are refused without one.
    if ($HotspotType -ne 'TermsOfUseAcceptance' -and $userList.Count -eq 0) {
        throw "The Hotspot object '$Name' cannot be $($Verb): hotspot type $HotspotType requires -User."
    }
}

<#
        .SYNOPSIS
        Updates a hotspot on a Sophos Firewall.

        .DESCRIPTION
        Updates a hotspot under PROTECT > Wireless > Hotspots using the Sophos Firewall XML
        API. The cmdlet reads the current hotspot first and writes the complete object back,
        overriding only the fields the caller passed explicitly; every other field keeps its
        value on the firewall. It needs an open connection from Connect-SfosFirewall, or the
        connection parameters supplied directly, and an account with administrative
        permission.

        Changing the interfaces or the hotspot type takes effect immediately and interrupts
        the sessions of clients currently connected through the portal. Preview the call with
        -WhatIf.

        .PARAMETER Name
        Required. Name of the hotspot to update. Accepts pipeline input by value or by
        property name, so Get-SfosHotspot can be piped into this cmdlet.

        .PARAMETER User
        Optional. Complete replacement list of the firewall users allowed to administer this
        hotspot. If omitted, the existing list is kept. A hotspot of type PasswordofTheDay or
        Voucher needs at least one; a hotspot of type TermsOfUseAcceptance has none, so
        switching a hotspot to one of the other two types requires this parameter in the same
        call.

        .PARAMETER Interface
        Optional. Complete replacement list of interfaces the hotspot is placed in front of,
        wireless networks by their network name. If omitted, the existing list is kept.

        .PARAMETER HotspotType
        Optional. 'TermsOfUseAcceptance', 'PasswordofTheDay' or 'Voucher'. If omitted, the
        existing value is kept. Switching the type requires the fields that type needs, in
        the same call or already stored on the firewall.

        .PARAMETER Description
        Optional. New free-text description. Pass an empty string to clear it. If omitted,
        the existing value is kept.

        .PARAMETER SessionExpiry
        Optional. Session lifetime for -HotspotType TermsOfUseAcceptance. If omitted, the
        existing value is kept.

        .PARAMETER TermsOfUse
        Optional. Terms of use text. If omitted, the existing value is kept.

        .PARAMETER TermsAcceptance
        Optional. 'Enable' or 'Disable' for the password and voucher types. If omitted, the
        existing value is kept.

        .PARAMETER PasswordCreationTime
        Optional. Full hour at which the daily password is regenerated, from '00:00' to
        '23:00'. If omitted, the existing value is kept.

        .PARAMETER Email
        Optional. Address the new daily password is sent to. If omitted, the existing value
        is kept.

        .PARAMETER SynchronizePSK
        Optional. 'Enable' or 'Disable'. If omitted, the existing value is kept.

        .PARAMETER Voucher
        Optional. Complete replacement list of voucher definition names for -HotspotType
        Voucher. If omitted, the existing list is kept.

        .PARAMETER DevicePerVoucher
        Optional. 'unlimited', '1', '2', '3', '4' or '5'. If omitted, the existing value is
        kept.

        .PARAMETER ApplicationFilterPolicy
        Optional. Application filter policy applied to hotspot clients. If omitted, the
        existing value is kept.

        .PARAMETER WebFilterPolicy
        Optional. Web filter policy applied to hotspot clients. If omitted, the existing
        value is kept.

        .PARAMETER IPSPolicy
        Optional. Intrusion prevention policy applied to hotspot clients. If omitted, the
        existing value is kept.

        .PARAMETER QoSPolicy
        Optional. Traffic shaping policy applied to hotspot clients. If omitted, the existing
        value is kept.

        .PARAMETER RedirectHTTPS
        Optional. 'Enable' or 'Disable'. If omitted, the existing value is kept.

        .PARAMETER HostnameType
        Optional. 'None (IP Address)' or 'Custom hostname'. If omitted, the existing value is
        kept.

        .PARAMETER Hostname
        Optional. Host name for -HostnameType 'Custom hostname'. If omitted, the existing
        value is kept.

        .PARAMETER RedirectURL
        Optional. 'Enable' or 'Disable'. If omitted, the existing value is kept.

        .PARAMETER URL
        Optional. Address clients are sent to after login. If omitted, the existing value is
        kept.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosHotspot.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the hotspot does not exist
        or the firewall rejects the update.

        .NOTES
        There is no parameter for the automatic firewall rule or for login page
        customization. The firewall does not return the automatic firewall rule field, so an
        update cannot preserve it; the page assets behind the customization fields are not
        readable either, so an update sent by this cmdlet always selects the standard login
        page.

        .EXAMPLE
        Set-SfosHotspot -Name 'GuestPortal' -SessionExpiry After12hours -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosHotspot -Name 'GuestPortal' -SessionExpiry After12hours

        Shortens the session lifetime of the portal and leaves every other field unchanged.

        .EXAMPLE
        Set-SfosHotspot -Name 'GuestPortal' -HotspotType Voucher -Voucher 'Conference day pass' -User 'hotspot-admin'

        Switches the portal to voucher authentication, which needs an administrative user
        list because the previous type had none.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpot/operations/AddHotspot%26UpdateHotspot.html

        .LINK
        Get-SfosHotspot

        .LINK
        New-SfosHotspot
#>
function Set-SfosHotspot {
    # PSAvoidUsingUsernameAndPasswordParams/PSAvoidUsingPlainTextForPassword are false
    # positives: -PasswordCreationTime is the hour of the day at which the firewall generates
    # the password of the day, not a credential, and the connection -Password parameter is
    # already a SecureString.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PasswordCreationTime')]
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 40)]
        [string]$Name,

        [AllowEmptyCollection()]
        [string[]]$User,

        [string[]]$Interface,

        [ValidateSet('TermsOfUseAcceptance', 'PasswordofTheDay', 'Voucher')]
        [string]$HotspotType,

        [AllowEmptyString()]
        [string]$Description,

        [ValidateSet('After2hours', 'After6hours', 'After12hours', 'After24hours', 'After1week')]
        [string]$SessionExpiry,

        [ValidateLength(0, 8192)]
        [string]$TermsOfUse,

        [ValidateSet('Enable', 'Disable')]
        [string]$TermsAcceptance,

        [ValidateSet('00:00', '01:00', '02:00', '03:00', '04:00', '05:00', '06:00', '07:00',
            '08:00', '09:00', '10:00', '11:00', '12:00', '13:00', '14:00', '15:00', '16:00',
            '17:00', '18:00', '19:00', '20:00', '21:00', '22:00', '23:00')]
        [string]$PasswordCreationTime,

        [AllowEmptyString()]
        [string]$Email,

        [ValidateSet('Enable', 'Disable')]
        [string]$SynchronizePSK,

        [string[]]$Voucher,

        [ValidateSet('unlimited', '1', '2', '3', '4', '5')]
        [string]$DevicePerVoucher,

        [AllowEmptyString()]
        [string]$ApplicationFilterPolicy,

        [AllowEmptyString()]
        [string]$WebFilterPolicy,

        [AllowEmptyString()]
        [string]$IPSPolicy,

        [AllowEmptyString()]
        [string]$QoSPolicy,

        [ValidateSet('Enable', 'Disable')]
        [string]$RedirectHTTPS,

        [ValidateSet('None (IP Address)', 'Custom hostname')]
        [string]$HostnameType,

        [AllowEmptyString()]
        [string]$Hostname,

        [ValidateSet('Enable', 'Disable')]
        [string]$RedirectURL,

        [AllowEmptyString()]
        [string]$URL,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $bp = $PSBoundParameters

        $existing = @(Get-SfosHotspot -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The Hotspot object '$Name' was not found."
        }
        $current = $existing[0]

        # @() wraps the whole if/else: a one-element array from a branch unrolls to a scalar
        # on assignment.
        $targetInterface = @(if ($bp.ContainsKey('Interface')) { $Interface } else { $current.InterfaceList })
        $targetVoucher = @(if ($bp.ContainsKey('Voucher')) { $Voucher } else { $current.VoucherList })
        $targetUser = @(if ($bp.ContainsKey('User')) { $User } else { $current.UserList })

        $targetHotspotType = if ($bp.ContainsKey('HotspotType')) { $HotspotType } else { [string]$current.HotspotType }
        $targetDescription = if ($bp.ContainsKey('Description')) { $Description } else { [string]$current.Description }
        $targetSessionExpiry = if ($bp.ContainsKey('SessionExpiry')) { $SessionExpiry } else { [string]$current.SessionExpiry }
        $targetTermsOfUse = if ($bp.ContainsKey('TermsOfUse')) { $TermsOfUse } else { [string]$current.TermsOfUse }
        $targetTermsAcceptance = if ($bp.ContainsKey('TermsAcceptance')) { $TermsAcceptance } else { [string]$current.TermsAcceptance }
        $targetPasswordCreationTime = if ($bp.ContainsKey('PasswordCreationTime')) { $PasswordCreationTime } else { [string]$current.PasswordCreationTime }
        $targetEmail = if ($bp.ContainsKey('Email')) { $Email } else { [string]$current.Email }
        $targetSynchronizePSK = if ($bp.ContainsKey('SynchronizePSK')) { $SynchronizePSK } else { [string]$current.SynchronizePSK }
        $targetDevicePerVoucher = if ($bp.ContainsKey('DevicePerVoucher')) { $DevicePerVoucher } else { [string]$current.DevicePerVoucher }
        $targetApplicationFilterPolicy = if ($bp.ContainsKey('ApplicationFilterPolicy')) { $ApplicationFilterPolicy } else { [string]$current.ApplicationFilterPolicy }
        $targetWebFilterPolicy = if ($bp.ContainsKey('WebFilterPolicy')) { $WebFilterPolicy } else { [string]$current.WebFilterPolicy }
        $targetIPSPolicy = if ($bp.ContainsKey('IPSPolicy')) { $IPSPolicy } else { [string]$current.IPSPolicy }
        $targetQoSPolicy = if ($bp.ContainsKey('QoSPolicy')) { $QoSPolicy } else { [string]$current.QoSPolicy }
        $targetRedirectHTTPS = if ($bp.ContainsKey('RedirectHTTPS')) { $RedirectHTTPS } else { [string]$current.RedirectHTTPS }
        $targetHostnameType = if ($bp.ContainsKey('HostnameType')) { $HostnameType } else { [string]$current.HostnameType }
        $targetHostname = if ($bp.ContainsKey('Hostname')) { $Hostname } else { [string]$current.Hostname }
        $targetRedirectURL = if ($bp.ContainsKey('RedirectURL')) { $RedirectURL } else { [string]$current.RedirectURL }
        $targetURL = if ($bp.ContainsKey('URL')) { $URL } else { [string]$current.URL }

        if (-not $targetTermsAcceptance) { $targetTermsAcceptance = 'Disable' }
        if (-not $targetRedirectHTTPS) { $targetRedirectHTTPS = 'Disable' }
        if (-not $targetHostnameType) { $targetHostnameType = 'None (IP Address)' }
        if (-not $targetRedirectURL) { $targetRedirectURL = 'Disable' }

        Assert-SfosHotspotCombination -Name $Name -Verb 'updated' -HotspotType $targetHotspotType `
            -SessionExpiry $targetSessionExpiry -TermsOfUse $targetTermsOfUse -TermsAcceptance $targetTermsAcceptance `
            -PasswordCreationTime $targetPasswordCreationTime -Voucher $targetVoucher `
            -HostnameType $targetHostnameType -Hostname $targetHostname -RedirectURL $targetRedirectURL `
            -URL $targetURL -User $targetUser

        if (-not $PSCmdlet.ShouldProcess("Hotspot '$Name' on $($params.Firewall)", 'Update')) {
            return
        }

        # A hotspot names a wireless network by its hardware name; any other interface name is
        # passed through unchanged.
        $interfaceOnWire = ConvertTo-SfosWirelessNetworkHardwareName -Params $params -Name $targetInterface

        $inner = New-SfosHotspotXml -Operation 'update' -Name $Name -Description $targetDescription `
            -AutoFirewallRule '' -Interface $interfaceOnWire -User $targetUser `
            -ApplicationFilterPolicy $targetApplicationFilterPolicy -WebFilterPolicy $targetWebFilterPolicy `
            -IPSPolicy $targetIPSPolicy -QoSPolicy $targetQoSPolicy -RedirectHTTPS $targetRedirectHTTPS `
            -HostnameType $targetHostnameType -Hostname $targetHostname -HotspotType $targetHotspotType `
            -SessionExpiry $targetSessionExpiry -TermsOfUse $targetTermsOfUse -TermsAcceptance $targetTermsAcceptance `
            -PasswordCreationTime $targetPasswordCreationTime -Email $targetEmail -SynchronizePSK $targetSynchronizePSK `
            -Voucher $targetVoucher -DevicePerVoucher $targetDevicePerVoucher -RedirectURL $targetRedirectURL `
            -URL $targetURL

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to update Hotspot object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'Hotspot' -Action 'update' -Target $Name
    }
}

<#
        .SYNOPSIS
        Removes a hotspot from a Sophos Firewall.

        .DESCRIPTION
        Deletes a hotspot under PROTECT > Wireless > Hotspots using the Sophos Firewall XML
        API. The cmdlet looks the hotspot up first and throws if it does not exist, and reads
        the object back afterwards to confirm that it is gone. It needs an open connection
        from Connect-SfosFirewall, or the connection parameters supplied directly, and an
        account with administrative permission.

        Deleting a hotspot removes the captive portal from its interfaces, so traffic through
        them is no longer intercepted and no longer requires a client login. Preview the call
        with -WhatIf.

        .PARAMETER Name
        Required. Name of the hotspot to delete. Accepts pipeline input by value or by
        property name, so Get-SfosHotspot can be piped into this cmdlet.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosHotspot.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the hotspot does not exist,
        if the firewall rejects the request, or if the hotspot is still present afterwards.

        .EXAMPLE
        Remove-SfosHotspot -Name 'GuestPortal' -WhatIf

        Shows what the call would delete without sending it to the firewall.

        .EXAMPLE
        Remove-SfosHotspot -Name 'GuestPortal'

        Deletes the portal and confirms that it is gone.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpot/HotSpot.html

        .LINK
        Get-SfosHotspot
#>
function Remove-SfosHotspot {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 40)]
        [string]$Name,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $existing = @(Get-SfosHotspot -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The Hotspot object '$Name' was not found."
        }

        if (-not $PSCmdlet.ShouldProcess("Hotspot '$Name' on $($params.Firewall)", 'Remove')) {
            return
        }

        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $inner = @"
<Remove>
  <Hotspot>
    <Name>$nameEsc</Name>
  </Hotspot>
</Remove>
"@

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to remove Hotspot object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'Hotspot' -Action 'remove' -Target $Name

        $stillThere = @(Get-SfosHotspot -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($stillThere.Count -gt 0) {
            throw "The firewall reported success but the Hotspot object '$Name' is still present."
        }
    }
}

#endregion

#region VoucherDefinition

<#
        .SYNOPSIS
        Retrieves the hotspot voucher definitions configured on a Sophos Firewall.

        .DESCRIPTION
        Retrieves the voucher definitions under PROTECT > Wireless > Hotspot voucher
        definition. A voucher definition is the template a hotspot of type Voucher issues
        codes from: how long a code stays valid and how much time or data it grants. Use this
        cmdlet to review the templates before a hotspot is created or changed. Returns
        PowerShell objects by default; use -AsXml for the raw XML nodes. The cmdlet only
        reads and requires an open connection from Connect-SfosFirewall, or the connection
        parameters supplied directly.

        The name filter is applied on the firewall and again locally, using a substring
        comparison in both places; an asterisk is not a wildcard.

        .PARAMETER NameLike
        Optional. Returns only definitions whose name contains this text. If omitted, all
        definitions are returned.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML nodes sent by the firewall instead of PowerShell
        objects. The same filter applies, so both forms return the same set.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per voucher definition with
        the properties Name, Description, ValidityPeriod, ValidityUnit, TimeQuota, QuotaUnit,
        DataVolume and DataUnit. Returns System.Xml.XmlElement when -AsXml is used, and an
        empty array when no definition matches.

        .NOTES
        A TimeQuota or DataVolume of 0 means the definition places no limit on that dimension.

        .EXAMPLE
        Get-SfosVoucherDefinition

        Lists every voucher definition on the firewall.

        .EXAMPLE
        Get-SfosVoucherDefinition | Format-Table Name, ValidityPeriod, ValidityUnit, DataVolume, DataUnit

        Produces an overview of what each voucher template grants.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsVoucherDefinition/HotSpotsVoucherDefinition.html

        .LINK
        New-SfosVoucherDefinition
#>
function Get-SfosVoucherDefinition {
    [CmdletBinding()]
    param(
        [string]$NameLike,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $filterXml = ''
    if ($NameLike) {
        $nameLikeEsc = ConvertTo-SfosXmlEscaped -Text $NameLike
        $filterXml = ('<Filter><key name="Name" criteria="like">{0}</key></Filter>' -f $nameLikeEsc)
    }

    $inner = @"
<Get>
  <VoucherDefinition>
    $filterXml
  </VoucherDefinition>
</Get>
"@

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve VoucherDefinition objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'VoucherDefinition' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/VoucherDefinition[Name]' | ForEach-Object -Process { $_.Node }

    $objects = foreach ($node in @($nodes)) {
        [PSCustomObject]@{
            Name           = [string]$node.Name
            Description    = [string]$node.Description
            ValidityPeriod = [string]$node.ValidityPeriod
            ValidityUnit   = [string]$node.ValidityUnit
            TimeQuota      = [string]$node.TimeQuota
            QuotaUnit      = [string]$node.QuotaUnit
            DataVolume     = [string]$node.DataVolume
            DataUnit       = [string]$node.DataUnit
        }
    }

    $objects = @($objects)
    if ($NameLike) {
        $objects = @($objects | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }

    if ($AsXml) {
        $keptNames = @($objects | ForEach-Object -Process { $_.Name })
        return @($nodes | Where-Object -FilterScript { $keptNames -contains $_.Name })
    }

    return $objects
}

<#
        .SYNOPSIS
        Builds the inner XML for a voucher definition create or update request. Internal
        helper, not exported.

        .DESCRIPTION
        Shared by New-SfosVoucherDefinition and Set-SfosVoucherDefinition. A time quota or
        data volume of 0 is left out of the request entirely: the firewall reports an unset
        limit as 0 on a read but rejects a 0 that is written back, so the field has to be
        omitted rather than zeroed.

        .PARAMETER Operation
        Required. 'add' or 'update'.

        .PARAMETER Name
        Required. Name of the voucher definition.

        .PARAMETER Description
        Optional. Free-text description.

        .PARAMETER ValidityPeriod
        Required. Validity period as a string.

        .PARAMETER ValidityUnit
        Required. Unit of the validity period.

        .PARAMETER TimeQuota
        Optional. Time quota as a string; omitted when empty or 0.

        .PARAMETER QuotaUnit
        Optional. Unit of the time quota; emitted only together with a time quota.

        .PARAMETER DataVolume
        Optional. Data volume as a string; omitted when empty or 0.

        .PARAMETER DataUnit
        Optional. Unit of the data volume; emitted only together with a data volume.
#>
function New-SfosVoucherDefinitionXml {
    # This function builds a string in memory and sends nothing, so it changes no state and
    # needs no ShouldProcess. It is not exported.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an XML string in memory; performs no API call and changes no state.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][ValidateSet('add', 'update')][string]$Operation,
        [Parameter(Mandatory)][string]$Name,
        [AllowEmptyString()][string]$Description,
        [Parameter(Mandatory)][string]$ValidityPeriod,
        [Parameter(Mandatory)][string]$ValidityUnit,
        [AllowEmptyString()][string]$TimeQuota,
        [AllowEmptyString()][string]$QuotaUnit,
        [AllowEmptyString()][string]$DataVolume,
        [AllowEmptyString()][string]$DataUnit
    )

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('    <Name>{0}</Name>' -f (ConvertTo-SfosXmlEscaped -Text $Name))
    $lines.Add('    <Description>{0}</Description>' -f (ConvertTo-SfosXmlEscaped -Text $Description))
    $lines.Add('    <ValidityPeriod>{0}</ValidityPeriod>' -f (ConvertTo-SfosXmlEscaped -Text $ValidityPeriod))
    $lines.Add('    <ValidityUnit>{0}</ValidityUnit>' -f (ConvertTo-SfosXmlEscaped -Text $ValidityUnit))

    # 0 reads back as "no limit" but is refused on a write, so an unset limit is omitted.
    if ($TimeQuota -and $TimeQuota -ne '0') {
        $lines.Add('    <TimeQuota>{0}</TimeQuota>' -f (ConvertTo-SfosXmlEscaped -Text $TimeQuota))
        if ($QuotaUnit) {
            $lines.Add('    <QuotaUnit>{0}</QuotaUnit>' -f (ConvertTo-SfosXmlEscaped -Text $QuotaUnit))
        }
    }
    if ($DataVolume -and $DataVolume -ne '0') {
        $lines.Add('    <DataVolume>{0}</DataVolume>' -f (ConvertTo-SfosXmlEscaped -Text $DataVolume))
        if ($DataUnit) {
            $lines.Add('    <DataUnit>{0}</DataUnit>' -f (ConvertTo-SfosXmlEscaped -Text $DataUnit))
        }
    }

    return @"
<Set operation="$Operation">
  <VoucherDefinition>
$($lines -join "`n")
  </VoucherDefinition>
</Set>
"@
}

<#
        .SYNOPSIS
        Creates a hotspot voucher definition on a Sophos Firewall.

        .DESCRIPTION
        Creates a voucher definition under PROTECT > Wireless > Hotspot voucher definition
        using the Sophos Firewall XML API. Use this cmdlet to define how long a voucher code
        stays valid and how much online time or data volume it grants, before assigning it to
        a hotspot of type Voucher. It needs an open connection from Connect-SfosFirewall, or
        the connection parameters supplied directly, and an account with administrative
        permission.

        Creating a definition issues no codes and changes no traffic on its own; it only
        becomes effective once a hotspot references it. The firewall applies the change
        immediately; no separate commit or reload is required.

        .PARAMETER Name
        Required. Name of the voucher definition, up to 60 characters.

        .PARAMETER ValidityPeriod
        Required. How long a redeemed voucher stays valid, between 1 and 730, counted in
        -ValidityUnit.

        .PARAMETER ValidityUnit
        Optional. Unit of -ValidityPeriod: 'Minutes', 'Hours' or 'Days'. Default 'Days'.

        .PARAMETER Description
        Optional. Free-text description. If omitted, an empty description is stored.

        .PARAMETER TimeQuota
        Optional. Maximum online time a voucher grants, counted in -QuotaUnit. If omitted,
        the voucher places no limit on online time.

        .PARAMETER QuotaUnit
        Optional. Unit of -TimeQuota: 'Minutes' or 'Hours'. Default 'Hours'. Ignored without
        -TimeQuota.

        .PARAMETER DataVolume
        Optional. Maximum data volume a voucher grants, counted in -DataUnit. If omitted, the
        voucher places no limit on data volume.

        .PARAMETER DataUnit
        Optional. Unit of -DataVolume: 'MB' or 'GB'. Default 'GB'. Ignored without
        -DataVolume.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        request.

        .NOTES
        A limit of 0 cannot be written. Omit -TimeQuota or -DataVolume to leave that
        dimension unlimited; the firewall then reports the field as 0 on a read.

        .EXAMPLE
        New-SfosVoucherDefinition -Name 'Conference day pass' -ValidityPeriod 1 -ValidityUnit Days -WhatIf

        Shows what the call would create without sending it to the firewall.

        .EXAMPLE
        New-SfosVoucherDefinition -Name 'Conference day pass' -ValidityPeriod 1 -ValidityUnit Days

        Creates a voucher template valid for one day, with no time or data limit.

        .EXAMPLE
        New-SfosVoucherDefinition -Name 'Visitor 2 GB' -ValidityPeriod 7 -ValidityUnit Days -DataVolume 2 -DataUnit GB

        Creates a template valid for a week that grants two gigabytes of traffic.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsVoucherDefinition/operations/AddHotspotVoucherDefinition%26UpdateHotspotVoucherDefinition.html

        .LINK
        Get-SfosVoucherDefinition

        .LINK
        New-SfosHotspot
#>
function New-SfosVoucherDefinition {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateLength(1, 60)]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateRange(1, 730)]
        [int]$ValidityPeriod,

        [ValidateSet('Minutes', 'Hours', 'Days')]
        [string]$ValidityUnit = 'Days',

        [string]$Description,

        [ValidateRange(1, 2147483647)]
        [int]$TimeQuota,

        [ValidateSet('Minutes', 'Hours')]
        [string]$QuotaUnit = 'Hours',

        [ValidateRange(1, 2147483647)]
        [int]$DataVolume,

        [ValidateSet('MB', 'GB')]
        [string]$DataUnit = 'GB',

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    if (-not $PSCmdlet.ShouldProcess("VoucherDefinition '$Name' on $($params.Firewall)", 'Create')) {
        return
    }

    $timeQuotaValue = ''
    if ($PSBoundParameters.ContainsKey('TimeQuota')) { $timeQuotaValue = [string]$TimeQuota }
    $dataVolumeValue = ''
    if ($PSBoundParameters.ContainsKey('DataVolume')) { $dataVolumeValue = [string]$DataVolume }

    $inner = New-SfosVoucherDefinitionXml -Operation 'add' -Name $Name -Description $Description `
        -ValidityPeriod ([string]$ValidityPeriod) -ValidityUnit $ValidityUnit `
        -TimeQuota $timeQuotaValue -QuotaUnit $QuotaUnit `
        -DataVolume $dataVolumeValue -DataUnit $DataUnit

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to create VoucherDefinition object '$Name': $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'VoucherDefinition' -Action 'create' -Target $Name
}

<#
        .SYNOPSIS
        Updates a hotspot voucher definition on a Sophos Firewall.

        .DESCRIPTION
        Updates a voucher definition under PROTECT > Wireless > Hotspot voucher definition
        using the Sophos Firewall XML API. The cmdlet reads the current definition first and
        writes the complete object back, overriding only the fields the caller passed
        explicitly; every other field keeps its value on the firewall. It needs an open
        connection from Connect-SfosFirewall, or the connection parameters supplied directly,
        and an account with administrative permission.

        Changing a definition affects the vouchers issued from it afterwards. Preview the
        call with -WhatIf. The firewall applies the change immediately; no separate commit or
        reload is required.

        .PARAMETER Name
        Required. Name of the definition to update. Accepts pipeline input by value or by
        property name, so Get-SfosVoucherDefinition can be piped into this cmdlet.

        .PARAMETER ValidityPeriod
        Optional. New validity period between 1 and 730. If omitted, the existing value is
        kept.

        .PARAMETER ValidityUnit
        Optional. 'Minutes', 'Hours' or 'Days'. If omitted, the existing value is kept.

        .PARAMETER Description
        Optional. New free-text description. Pass an empty string to clear it. If omitted,
        the existing value is kept.

        .PARAMETER TimeQuota
        Optional. New maximum online time. If omitted, the existing value is kept. Use
        -ClearTimeQuota to remove the limit.

        .PARAMETER QuotaUnit
        Optional. 'Minutes' or 'Hours'. If omitted, the existing value is kept.

        .PARAMETER ClearTimeQuota
        Optional. Removes the time limit from the definition. The firewall does not accept a
        written 0, so an unlimited quota is expressed by leaving the field out; this switch
        does that.

        .PARAMETER DataVolume
        Optional. New maximum data volume. If omitted, the existing value is kept. Use
        -ClearDataVolume to remove the limit.

        .PARAMETER DataUnit
        Optional. 'MB' or 'GB'. If omitted, the existing value is kept.

        .PARAMETER ClearDataVolume
        Optional. Removes the data limit from the definition, for the same reason as
        -ClearTimeQuota.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosVoucherDefinition.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the definition does not
        exist or the firewall rejects the update.

        .NOTES
        A partial update replaces the whole definition on the firewall, so this cmdlet always
        resends every field. An unset time or data limit reads back as 0 and is resent as an
        omitted field, because the firewall refuses a written 0.

        .EXAMPLE
        Set-SfosVoucherDefinition -Name 'Visitor 2 GB' -DataVolume 5 -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosVoucherDefinition -Name 'Visitor 2 GB' -DataVolume 5

        Raises the data allowance of the definition and leaves every other field unchanged.

        .EXAMPLE
        Set-SfosVoucherDefinition -Name 'Visitor 2 GB' -ClearDataVolume

        Removes the data limit from the definition.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsVoucherDefinition/operations/AddHotspotVoucherDefinition%26UpdateHotspotVoucherDefinition.html

        .LINK
        Get-SfosVoucherDefinition
#>
function Set-SfosVoucherDefinition {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [string]$Name,

        [ValidateRange(1, 730)]
        [int]$ValidityPeriod,

        [ValidateSet('Minutes', 'Hours', 'Days')]
        [string]$ValidityUnit,

        [AllowEmptyString()]
        [string]$Description,

        [ValidateRange(1, 2147483647)]
        [int]$TimeQuota,

        [ValidateSet('Minutes', 'Hours')]
        [string]$QuotaUnit,

        [switch]$ClearTimeQuota,

        [ValidateRange(1, 2147483647)]
        [int]$DataVolume,

        [ValidateSet('MB', 'GB')]
        [string]$DataUnit,

        [switch]$ClearDataVolume,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $bp = $PSBoundParameters

        if ($ClearTimeQuota -and $bp.ContainsKey('TimeQuota')) {
            throw "The VoucherDefinition object '$Name' cannot be updated: -TimeQuota and -ClearTimeQuota contradict each other."
        }
        if ($ClearDataVolume -and $bp.ContainsKey('DataVolume')) {
            throw "The VoucherDefinition object '$Name' cannot be updated: -DataVolume and -ClearDataVolume contradict each other."
        }

        $existing = @(Get-SfosVoucherDefinition -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The VoucherDefinition object '$Name' was not found."
        }
        $current = $existing[0]

        $targetValidityPeriod = if ($bp.ContainsKey('ValidityPeriod')) { [string]$ValidityPeriod } else { [string]$current.ValidityPeriod }
        $targetValidityUnit = if ($bp.ContainsKey('ValidityUnit')) { $ValidityUnit } else { [string]$current.ValidityUnit }
        $targetDescription = if ($bp.ContainsKey('Description')) { $Description } else { [string]$current.Description }
        $targetQuotaUnit = if ($bp.ContainsKey('QuotaUnit')) { $QuotaUnit } else { [string]$current.QuotaUnit }
        $targetDataUnit = if ($bp.ContainsKey('DataUnit')) { $DataUnit } else { [string]$current.DataUnit }

        $targetTimeQuota = ''
        if (-not $ClearTimeQuota) {
            $targetTimeQuota = if ($bp.ContainsKey('TimeQuota')) { [string]$TimeQuota } else { [string]$current.TimeQuota }
        }
        $targetDataVolume = ''
        if (-not $ClearDataVolume) {
            $targetDataVolume = if ($bp.ContainsKey('DataVolume')) { [string]$DataVolume } else { [string]$current.DataVolume }
        }

        if (-not $targetValidityUnit) { $targetValidityUnit = 'Days' }

        if (-not $PSCmdlet.ShouldProcess("VoucherDefinition '$Name' on $($params.Firewall)", 'Update')) {
            return
        }

        $inner = New-SfosVoucherDefinitionXml -Operation 'update' -Name $Name -Description $targetDescription `
            -ValidityPeriod $targetValidityPeriod -ValidityUnit $targetValidityUnit `
            -TimeQuota $targetTimeQuota -QuotaUnit $targetQuotaUnit `
            -DataVolume $targetDataVolume -DataUnit $targetDataUnit

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to update VoucherDefinition object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'VoucherDefinition' -Action 'update' -Target $Name
    }
}

<#
        .SYNOPSIS
        Removes a hotspot voucher definition from a Sophos Firewall.

        .DESCRIPTION
        Deletes a voucher definition under PROTECT > Wireless > Hotspot voucher definition
        using the Sophos Firewall XML API. The cmdlet looks the definition up first and
        throws if it does not exist, and reads the object back afterwards to confirm that it
        is gone. It needs an open connection from Connect-SfosFirewall, or the connection
        parameters supplied directly, and an account with administrative permission.

        A definition that a hotspot still references cannot be deleted; remove it from the
        hotspot first. Preview the call with -WhatIf.

        .PARAMETER Name
        Required. Name of the definition to delete. Accepts pipeline input by value or by
        property name, so Get-SfosVoucherDefinition can be piped into this cmdlet.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.Management.Automation.PSCustomObject. Name is bound by value or by property
        name, for example from Get-SfosVoucherDefinition.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the definition does not
        exist, if the firewall rejects the request, or if the definition is still present
        afterwards.

        .EXAMPLE
        Remove-SfosVoucherDefinition -Name 'Conference day pass' -WhatIf

        Shows what the call would delete without sending it to the firewall.

        .EXAMPLE
        Remove-SfosVoucherDefinition -Name 'Conference day pass'

        Deletes the voucher template and confirms that it is gone.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsVoucherDefinition/HotSpotsVoucherDefinition.html

        .LINK
        Get-SfosVoucherDefinition
#>
function Remove-SfosVoucherDefinition {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [string]$Name,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $existing = @(Get-SfosVoucherDefinition -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The VoucherDefinition object '$Name' was not found."
        }

        if (-not $PSCmdlet.ShouldProcess("VoucherDefinition '$Name' on $($params.Firewall)", 'Remove')) {
            return
        }

        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $inner = @"
<Remove>
  <VoucherDefinition>
    <Name>$nameEsc</Name>
  </VoucherDefinition>
</Remove>
"@

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to remove VoucherDefinition object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'VoucherDefinition' -Action 'remove' -Target $Name

        $stillThere = @(Get-SfosVoucherDefinition -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($stillThere.Count -gt 0) {
            throw "The firewall reported success but the VoucherDefinition object '$Name' is still present."
        }
    }
}

#endregion

#region GeneralVoucherOptions

<#
        .SYNOPSIS
        Reads the general hotspot voucher options from a Sophos Firewall.

        .DESCRIPTION
        Reads the general voucher options under PROTECT > Wireless > Hotspot settings, the
        single instance of this configuration on the firewall. They control whether expired
        voucher codes are removed from the appliance database and after how many days. Use
        this cmdlet to check the retention setting before changing it. Returns a
        PowerShell-friendly object by default; use -AsXml for the raw XML node. The cmdlet
        only reads and requires an open connection from Connect-SfosFirewall, or the
        connection parameters supplied directly.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML node sent by the firewall instead of a PowerShell
        object.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object with the properties
        DeleteOption and DeleteExpiredVouchersAfter. Returns System.Xml.XmlElement when
        -AsXml is used.

        .NOTES
        DeleteExpiredVouchersAfter only takes effect while DeleteOption is Enable.

        .EXAMPLE
        Get-SfosGeneralVoucherOptions

        Reads the voucher retention configuration of the firewall.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsVoucherOptions/HotSpotsVoucherOptions.html

        .LINK
        Set-SfosGeneralVoucherOptions
#>
function Get-SfosGeneralVoucherOptions {
    # PSUseSingularNouns is suppressed on purpose: GeneralVoucherOptions is the Sophos API
    # block name itself, one settings object with no singular child. A singular noun would
    # wrongly suggest a single option.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'GeneralVoucherOptions is the Sophos API block name itself, a settings object with no singular child.')]
    [CmdletBinding()]
    param(
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $node = Get-SfosAdvancedConfigurationNode -Params $params -Block 'GeneralVoucherOptions'
    if (-not $node) {
        throw 'The general voucher options could not be retrieved from the firewall.'
    }

    if ($AsXml) {
        return $node
    }

    return [PSCustomObject]@{
        DeleteOption               = [string]$node.DeleteOption
        DeleteExpiredVouchersAfter = [string]$node.DeleteExpiredVouchersAfter
    }
}

<#
        .SYNOPSIS
        Reads one block of the hotspot advanced configuration. Internal helper, not exported.

        .DESCRIPTION
        Sends a Get for the AdvancedConfiguration root and returns the named child element,
        or nothing when the firewall omits it. The firewall leaves the WalledGarden block out
        of the response entirely while no network is allowed, so a missing block is a normal
        answer and not an error.

        .PARAMETER Params
        Required. The resolved connection parameters from Resolve-SfosParameters.

        .PARAMETER Block
        Required. Name of the child element to return: 'GeneralVoucherOptions',
        'LoginPageCertificate' or 'WalledGarden'.
#>
function Get-SfosAdvancedConfigurationNode {
    [CmdletBinding()]
    [OutputType([System.Xml.XmlElement])]
    param(
        [Parameter(Mandatory)]
        [object]$Params,

        [Parameter(Mandatory)]
        [ValidateSet('GeneralVoucherOptions', 'LoginPageCertificate', 'WalledGarden')]
        [string]$Block
    )

    $inner = '<Get><AdvancedConfiguration></AdvancedConfiguration></Get>'

    try {
        $response = Invoke-SfosApi -Firewall $Params.Firewall `
            -Port $Params.Port `
            -Username $Params.Username `
            -Password $Params.Password `
            -InnerXml $inner -SkipCertificateCheck:$Params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve the hotspot advanced configuration: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'AdvancedConfiguration' -Action 'get'

    # A bare 'return', not 'return $null': the caller wraps this in a truthiness test, and an
    # absent block is a valid answer for WalledGarden.
    $node = $XmlResponse.SelectSingleNode("/Response/AdvancedConfiguration/$Block")
    if (-not $node) {
        return
    }

    return $node
}

<#
        .SYNOPSIS
        Updates the general hotspot voucher options on a Sophos Firewall.

        .DESCRIPTION
        Updates the general voucher options under PROTECT > Wireless > Hotspot settings using
        the Sophos Firewall XML API. The cmdlet reads the current values first and writes
        both fields back, overriding only what the caller passed explicitly. It needs an open
        connection from Connect-SfosFirewall, or the connection parameters supplied directly,
        and an account with administrative permission.

        Enabling the deletion option makes the firewall discard expired voucher codes from
        its database after the configured number of days, which cannot be undone for the
        codes already removed. Preview the call with -WhatIf. The change affects only the
        voucher database, not any client currently connected through a hotspot.

        .PARAMETER DeleteOption
        Optional. 'Enable' removes expired vouchers from the database, 'Disable' keeps them.
        If omitted, the existing value is kept.

        .PARAMETER DeleteExpiredVouchersAfter
        Optional. Number of days between 1 and 365 after which an expired voucher is removed.
        If omitted, the existing value is kept. The field only takes effect while
        -DeleteOption is Enable.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .NOTES
        The firewall does not accept a retention period of 0, so the field is left out of the
        request while the stored value is 0.

        .EXAMPLE
        Set-SfosGeneralVoucherOptions -DeleteOption Enable -DeleteExpiredVouchersAfter 30 -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosGeneralVoucherOptions -DeleteOption Enable -DeleteExpiredVouchersAfter 30

        Removes expired voucher codes from the database thirty days after they expire.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsVoucherOptions/operations/UpdateHotspotVoucherOptions.html

        .LINK
        Get-SfosGeneralVoucherOptions
#>
function Set-SfosGeneralVoucherOptions {
    # PSUseSingularNouns is suppressed on purpose: see Get-SfosGeneralVoucherOptions.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'GeneralVoucherOptions is the Sophos API block name itself, a settings object with no singular child.')]
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [ValidateSet('Enable', 'Disable')]
        [string]$DeleteOption,

        [ValidateRange(1, 365)]
        [int]$DeleteExpiredVouchersAfter,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    $bp = $PSBoundParameters

    $current = Get-SfosGeneralVoucherOptions -Firewall $params.Firewall `
        -Port $params.Port `
        -Username $params.Username `
        -Password $params.Password `
        -SkipCertificateCheck:$params.SkipCertificateCheck

    $targetDeleteOption = if ($bp.ContainsKey('DeleteOption')) { $DeleteOption } else { [string]$current.DeleteOption }
    $targetAfter = if ($bp.ContainsKey('DeleteExpiredVouchersAfter')) { [string]$DeleteExpiredVouchersAfter } else { [string]$current.DeleteExpiredVouchersAfter }

    if (-not $PSCmdlet.ShouldProcess("General voucher options on $($params.Firewall)", 'Update')) {
        return
    }

    # 0 is what the firewall reports for an unset retention period, but it refuses a written
    # 0, so the field is omitted in that case rather than sent.
    $afterXml = ''
    if ($targetAfter -and $targetAfter -ne '0') {
        $afterXml = '      <DeleteExpiredVouchersAfter>{0}</DeleteExpiredVouchersAfter>' -f (ConvertTo-SfosXmlEscaped -Text $targetAfter)
    }

    $deleteOptionEsc = ConvertTo-SfosXmlEscaped -Text $targetDeleteOption

    $inner = @"
<Set operation="update">
  <AdvancedConfiguration>
    <GeneralVoucherOptions>
      <DeleteOption>$deleteOptionEsc</DeleteOption>
$afterXml
    </GeneralVoucherOptions>
  </AdvancedConfiguration>
</Set>
"@

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to update the general voucher options: $($_.Exception.Message)"
    }

    # The status of an AdvancedConfiguration write is reported under the sub-block that was
    # sent, not under the root element.
    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'GeneralVoucherOptions' -Action 'update'
}

#endregion

#region LoginPageCertificate

<#
        .SYNOPSIS
        Reads the hotspot login page certificate setting from a Sophos Firewall.

        .DESCRIPTION
        Reads the certificate the firewall presents on the hotspot login page, configured
        under PROTECT > Wireless > Hotspot settings. This is the single instance of this
        setting on the appliance. Use this cmdlet to check which certificate clients see
        before they authenticate at a captive portal. Returns a PowerShell-friendly object by
        default; use -AsXml for the raw XML node. The cmdlet only reads and requires an open
        connection from Connect-SfosFirewall, or the connection parameters supplied directly.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML node sent by the firewall instead of a PowerShell
        object.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object with the property
        Certificate. Returns System.Xml.XmlElement when -AsXml is used.

        .EXAMPLE
        Get-SfosLoginPageCertificate

        Reads the certificate assigned to the hotspot login page.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsLoginCertificate/HotSpotsLoginCertificate.html

        .LINK
        Set-SfosLoginPageCertificate
#>
function Get-SfosLoginPageCertificate {
    [CmdletBinding()]
    param(
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $node = Get-SfosAdvancedConfigurationNode -Params $params -Block 'LoginPageCertificate'
    if (-not $node) {
        throw 'The hotspot login page certificate setting could not be retrieved from the firewall.'
    }

    if ($AsXml) {
        return $node
    }

    return [PSCustomObject]@{
        Certificate = [string]$node.Certificate
    }
}

<#
        .SYNOPSIS
        Sets the hotspot login page certificate on a Sophos Firewall.

        .DESCRIPTION
        Assigns the certificate the firewall presents on the hotspot login page, configured
        under PROTECT > Wireless > Hotspot settings, using the Sophos Firewall XML API. It
        needs an open connection from Connect-SfosFirewall, or the connection parameters
        supplied directly, and an account with administrative permission.

        The setting applies to every hotspot on the appliance. A certificate the clients do
        not trust makes their browsers warn them before the portal appears, so use a
        certificate whose issuer the client devices already trust and whose subject matches
        the hotspot hostname. Preview the call with -WhatIf. The firewall applies the change
        immediately; no separate commit or reload is required.

        .PARAMETER Certificate
        Required. Name of a certificate that exists on the firewall.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .EXAMPLE
        Set-SfosLoginPageCertificate -Certificate 'ApplianceCertificate' -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosLoginPageCertificate -Certificate 'ApplianceCertificate'

        Presents the appliance certificate on the hotspot login page.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsLoginCertificate/operations/UpdateLoginCertificate.html

        .LINK
        Get-SfosLoginPageCertificate
#>
function Set-SfosLoginPageCertificate {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 255)]
        [string]$Certificate,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        if (-not $PSCmdlet.ShouldProcess("Hotspot login page certificate on $($params.Firewall)", "Set to '$Certificate'")) {
            return
        }

        $certificateEsc = ConvertTo-SfosXmlEscaped -Text $Certificate

        $inner = @"
<Set operation="update">
  <AdvancedConfiguration>
    <LoginPageCertificate>
      <Certificate>$certificateEsc</Certificate>
    </LoginPageCertificate>
  </AdvancedConfiguration>
</Set>
"@

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Failed to set the hotspot login page certificate to '$Certificate': $($_.Exception.Message)"
        }

        # The status of an AdvancedConfiguration write is reported under the sub-block that
        # was sent, not under the root element.
        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'LoginPageCertificate' -Action 'update' -Target $Certificate
    }
}

#endregion

#region WalledGarden

<#
        .SYNOPSIS
        Reads the hotspot walled garden from a Sophos Firewall.

        .DESCRIPTION
        Reads the walled garden under PROTECT > Wireless > Hotspot settings, the list of
        hosts and networks a hotspot client may reach before authenticating at the captive
        portal. Use this cmdlet to check what an unauthenticated client can already talk to.
        Returns a PowerShell-friendly object by default; use -AsXml for the raw XML node. The
        cmdlet only reads and requires an open connection from Connect-SfosFirewall, or the
        connection parameters supplied directly.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML node sent by the firewall instead of a PowerShell
        object. Returns nothing while the walled garden is empty, because the firewall omits
        the element in that case.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object with the property
        AllowedNetworkList, always an array and empty while nothing is allowed. Returns
        System.Xml.XmlElement when -AsXml is used.

        .NOTES
        The firewall leaves the walled garden out of its response entirely while the list is
        empty, and returns it once the first entry is added. This cmdlet reports that state
        as an empty list rather than as an error.

        .EXAMPLE
        Get-SfosWalledGarden

        Reads the hosts and networks reachable before a hotspot login.

        .EXAMPLE
        (Get-SfosWalledGarden).AllowedNetworkList

        Returns just the list of allowed host and network object names.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsWalledGarden/HotSpotsWalledGarden.html

        .LINK
        Set-SfosWalledGarden
#>
function Get-SfosWalledGarden {
    [CmdletBinding()]
    param(
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $node = Get-SfosAdvancedConfigurationNode -Params $params -Block 'WalledGarden'

    if ($AsXml) {
        # A bare 'return' for the empty walled garden: the firewall leaves the block out of
        # the response entirely while the list is empty, and an empty result is not $null.
        if (-not $node) { return }
        return $node
    }

    $allowed = @()
    if ($node) {
        $allowed = @($node.SelectNodes('AllowedNetworks') | ForEach-Object -Process { [string]$_.InnerText })
    }

    return [PSCustomObject]@{
        AllowedNetworkList = @($allowed)
    }
}

<#
        .SYNOPSIS
        Replaces the hotspot walled garden on a Sophos Firewall.

        .DESCRIPTION
        Sets the walled garden under PROTECT > Wireless > Hotspot settings using the Sophos
        Firewall XML API. The list passed here replaces the stored list in full. Use
        Add-SfosWalledGardenMember or Remove-SfosWalledGardenMember to change a single entry
        instead. It needs an open connection from Connect-SfosFirewall, or the connection
        parameters supplied directly, and an account with administrative permission.

        Everything in the walled garden is reachable by clients that have not authenticated
        at the captive portal, so an entry added here weakens the portal for every hotspot on
        the appliance. Keep the list to what the login page itself needs. Preview the call
        with -WhatIf. The firewall applies the change immediately; no separate commit or
        reload is required.

        .PARAMETER AllowedNetwork
        Required. Complete replacement list of host and network object names. Each entry must
        be the name of an existing IP host, IP host group, MAC host, FQDN host, FQDN host
        group, country group or country object on the firewall. Pass an empty array to clear
        the walled garden.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .EXAMPLE
        Set-SfosWalledGarden -AllowedNetwork 'PortalHost' -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosWalledGarden -AllowedNetwork 'PortalHost', 'PaymentGateway'

        Allows unauthenticated hotspot clients to reach the two named host objects and
        nothing else.

        .EXAMPLE
        Set-SfosWalledGarden -AllowedNetwork @()

        Clears the walled garden, so unauthenticated clients reach nothing but the portal.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsWalledGarden/operations/HotspotWalledGarden.html

        .LINK
        Get-SfosWalledGarden

        .LINK
        Add-SfosWalledGardenMember
#>
function Set-SfosWalledGarden {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$AllowedNetwork,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    if (-not $PSCmdlet.ShouldProcess("Hotspot walled garden on $($params.Firewall)", 'Update')) {
        return
    }

    # Where-Object, not just @(): @($null) is a one-element array holding $null, which would
    # put an empty <AllowedNetworks/> on the wire.
    $entries = ''
    foreach ($item in @($AllowedNetwork | Where-Object { $_ })) {
        $entries += '      <AllowedNetworks>{0}</AllowedNetworks>{1}' -f (ConvertTo-SfosXmlEscaped -Text $item), "`n"
    }

    $inner = @"
<Set operation="update">
  <AdvancedConfiguration>
    <WalledGarden>
$entries    </WalledGarden>
  </AdvancedConfiguration>
</Set>
"@

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to update the hotspot walled garden: $($_.Exception.Message)"
    }

    # The status of an AdvancedConfiguration write is reported under the sub-block that was
    # sent, not under the root element.
    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WalledGarden' -Action 'update'
}

<#
        .SYNOPSIS
        Adds hosts or networks to the hotspot walled garden on a Sophos Firewall.

        .DESCRIPTION
        Adds one or more entries to the walled garden under PROTECT > Wireless > Hotspot
        settings. The cmdlet reads the current list first and writes it back with the new
        entries appended, so the entries already allowed are preserved. It needs an open
        connection from Connect-SfosFirewall, or the connection parameters supplied directly,
        and an account with administrative permission.

        Every entry added here becomes reachable by clients that have not authenticated at
        any captive portal on the appliance. Preview the call with -WhatIf. Names already in
        the list are ignored.

        .PARAMETER AllowedNetwork
        Required. Names of the host and network objects to add. Each entry must be the name
        of an existing IP host, IP host group, MAC host, FQDN host, FQDN host group, country
        group or country object on the firewall.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.String. AllowedNetwork can be supplied by value or by property name.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .EXAMPLE
        Add-SfosWalledGardenMember -AllowedNetwork 'PaymentGateway' -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Add-SfosWalledGardenMember -AllowedNetwork 'PaymentGateway'

        Allows unauthenticated hotspot clients to reach the named host object as well.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsWalledGarden/operations/HotspotWalledGarden.html

        .LINK
        Get-SfosWalledGarden

        .LINK
        Remove-SfosWalledGardenMember
#>
function Add-SfosWalledGardenMember {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string[]]$AllowedNetwork,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $current = Get-SfosWalledGarden -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -SkipCertificateCheck:$params.SkipCertificateCheck

        $currentList = @($current.AllowedNetworkList)
        $toAdd = @($AllowedNetwork | Where-Object -FilterScript { $currentList -notcontains $_ })

        if ($toAdd.Count -eq 0) {
            Write-Verbose 'Every host or network named is already in the hotspot walled garden.'
            return
        }

        if (-not $PSCmdlet.ShouldProcess("Hotspot walled garden on $($params.Firewall)", "Add $($toAdd -join ', ')")) {
            return
        }

        Set-SfosWalledGarden -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -SkipCertificateCheck:$params.SkipCertificateCheck `
            -AllowedNetwork @($currentList + $toAdd) `
            -Confirm:$false
    }
}

<#
        .SYNOPSIS
        Removes hosts or networks from the hotspot walled garden on a Sophos Firewall.

        .DESCRIPTION
        Removes one or more entries from the walled garden under PROTECT > Wireless >
        Hotspot settings. The cmdlet reads the current list first, throws if a named entry is
        not in it, writes the list back without the removed entries, and reads it back
        afterwards to confirm that they are gone. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with administrative permission.

        Removing an entry means unauthenticated hotspot clients can no longer reach it, which
        can break a login page that depends on an external resource. Preview the call with
        -WhatIf.

        .PARAMETER AllowedNetwork
        Required. Names of the host and network objects to remove from the walled garden. The
        objects themselves are not deleted.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs administrative permission.
        If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .INPUTS
        System.String. AllowedNetwork can be supplied by value or by property name.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if a named entry is not in the
        walled garden, or if it is still there afterwards.

        .EXAMPLE
        Remove-SfosWalledGardenMember -AllowedNetwork 'PaymentGateway' -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Remove-SfosWalledGardenMember -AllowedNetwork 'PaymentGateway'

        Stops unauthenticated hotspot clients from reaching the named host object and
        confirms the change.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/HotSpotsWalledGarden/operations/HotspotWalledGarden.html

        .LINK
        Get-SfosWalledGarden

        .LINK
        Add-SfosWalledGardenMember
#>
function Remove-SfosWalledGardenMember {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string[]]$AllowedNetwork,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    }

    process {
        $current = Get-SfosWalledGarden -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -SkipCertificateCheck:$params.SkipCertificateCheck

        $currentList = @($current.AllowedNetworkList)
        $missing = @($AllowedNetwork | Where-Object -FilterScript { $currentList -notcontains $_ })
        if ($missing.Count -gt 0) {
            throw "The hotspot walled garden does not contain $($missing -join ', ')."
        }

        if (-not $PSCmdlet.ShouldProcess("Hotspot walled garden on $($params.Firewall)", "Remove $($AllowedNetwork -join ', ')")) {
            return
        }

        $newList = @($currentList | Where-Object -FilterScript { $AllowedNetwork -notcontains $_ })

        Set-SfosWalledGarden -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -SkipCertificateCheck:$params.SkipCertificateCheck `
            -AllowedNetwork $newList `
            -Confirm:$false

        # Read back and throw rather than trust the firewall's status: a list that silently
        # refuses to shrink would otherwise report success and change nothing.
        $after = Get-SfosWalledGarden -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -SkipCertificateCheck:$params.SkipCertificateCheck

        $stillThere = @(@($after.AllowedNetworkList) | Where-Object -FilterScript { $AllowedNetwork -contains $_ })
        if ($stillThere.Count -gt 0) {
            throw "The firewall reported success but the hotspot walled garden still contains $($stillThere -join ', ')."
        }
    }
}

#endregion

#region Read-only wireless hardware and global settings

<#
        .SYNOPSIS
        Retrieves the access points registered on a Sophos Firewall.

        .DESCRIPTION
        Retrieves the access points under PROTECT > Wireless > Access points. Use this cmdlet
        to inventory the devices an appliance manages, the group and the wireless networks
        each one serves, and its radio configuration. Returns PowerShell objects by default;
        use -AsXml for the raw XML nodes. The cmdlet only reads and requires an open
        connection from Connect-SfosFirewall, or the connection parameters supplied directly.

        There is no create, update or delete cmdlet for an access point in this module; an
        access point registers itself with the appliance and its configuration is changed in
        the web console.

        .PARAMETER LabelLike
        Optional. Returns only access points whose label contains this text. The API supports
        no server-side filter for this entity, so the filter is applied locally after the
        full list is received. Matching is a substring comparison; an asterisk is not a
        wildcard. If omitted, all access points are returned.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML nodes sent by the firewall instead of PowerShell
        objects. The same filter applies, so both forms return the same set.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per access point with the
        properties ID, Label, Country, Group, NetworkList, MeshNetworkList, Band,
        'Channel2.4GHz', DynChan, TimeBasedScan, ScanTime, TXPower, Channel5GHz, DynChan5GHz,
        TimeBasedScan5GHz, ScanTime5GHz, TXPower5GHz, STP, VLANTagging, APVLANID and
        AllowedChannels. NetworkList and MeshNetworkList are always arrays. Returns
        System.Xml.XmlElement when -AsXml is used, and an empty array when no access point
        is registered.

        .NOTES
        The property mapping follows the element names of the vendor sample for this entity,
        including its spelling of the mesh wrapper. It could not be confirmed against
        hardware, because a virtual appliance registers no access point. Use -AsXml when a
        field is missing from the standard output.

        The 2.4 GHz channel is reported under a property whose name contains a dot, so it
        needs quoting to read.

        .EXAMPLE
        Get-SfosWirelessAccessPoint

        Lists every access point registered on the firewall.

        .EXAMPLE
        Get-SfosWirelessAccessPoint | Format-Table Label, Group, Band, TXPower, AllowedChannels

        Produces a short radio inventory of the managed access points.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessaccesspoints/wirelessaccesspoints.html

        .LINK
        Get-SfosWirelessGrouping
#>
function Get-SfosWirelessAccessPoint {
    [CmdletBinding()]
    param(
        [string]$LabelLike,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    # No server-side filter: the API documents no filter key for this entity, and an
    # unsupported key is ignored rather than rejected, which would turn the filter into a
    # silent full listing.
    $inner = '<Get><WirelessAccessPoint></WirelessAccessPoint></Get>'

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve WirelessAccessPoint objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessAccessPoint' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/WirelessAccessPoint[ID]' | ForEach-Object -Process { $_.Node }

    $objects = foreach ($node in @($nodes)) {
        $networkNodes = @($node.SelectNodes('WirelessNetworks/Network'))
        # The vendor sample spells the mesh wrapper and its child without the 'r'.
        $meshNodes = @($node.SelectNodes('MeshNetwoks/MeshNetwok'))

        # SelectSingleNode, not property access: a dot inside the element name would be read
        # as a property of a property.
        $channel24 = $node.SelectSingleNode('Channel2.4GHz')
        $channel24Text = ''
        if ($channel24) { $channel24Text = [string]$channel24.InnerText }

        [PSCustomObject]@{
            ID                = [string]$node.ID
            Label             = [string]$node.Label
            Country           = [string]$node.Country
            Group             = [string]$node.Group
            NetworkList       = @($networkNodes | ForEach-Object -Process { [string]$_.InnerText })
            MeshNetworkList   = @($meshNodes | ForEach-Object -Process {
                    [PSCustomObject]@{
                        MeshID = [string]$_.MeshID
                        Role   = [string]$_.Role
                    }
                })
            Band              = [string]$node.Band
            'Channel2.4GHz'   = $channel24Text
            DynChan           = [string]$node.DynChan
            TimeBasedScan     = [string]$node.TimeBasedScan
            ScanTime          = [string]$node.ScanTime.Time
            TXPower           = [string]$node.TXPower
            Channel5GHz       = [string]$node.Channel5GHz
            DynChan5GHz       = [string]$node.DynChan5GHz
            TimeBasedScan5GHz = [string]$node.TimeBasedScan5GHz
            ScanTime5GHz      = [string]$node.ScanTime5GHz.Time
            TXPower5GHz       = [string]$node.TXPower5GHz
            STP               = [string]$node.STP
            VLANTagging       = [string]$node.VLANTagging
            APVLANID          = [string]$node.APVLANID
            AllowedChannels   = [string]$node.AllowedChannels
        }
    }

    $objects = @($objects)
    if ($LabelLike) {
        $objects = @($objects | Where-Object -FilterScript { $_.Label -like "*$LabelLike*" })
    }

    if ($AsXml) {
        $keptIds = @($objects | ForEach-Object -Process { $_.ID })
        return @($nodes | Where-Object -FilterScript { $keptIds -contains $_.ID })
    }

    return $objects
}

<#
        .SYNOPSIS
        Retrieves the wireless mesh networks configured on a Sophos Firewall.

        .DESCRIPTION
        Retrieves the mesh networks under PROTECT > Wireless > Mesh networks. A mesh network
        links access points over the air, so a device without a cable uplink can still serve
        clients. Use this cmdlet to review which access points hold which role in a mesh.
        Returns PowerShell objects by default; use -AsXml for the raw XML nodes. The cmdlet
        only reads and requires an open connection from Connect-SfosFirewall, or the
        connection parameters supplied directly.

        There is no create, update or delete cmdlet for a mesh network in this module; a mesh
        needs access points to be assigned to it and is configured in the web console.

        .PARAMETER MeshIDLike
        Optional. Returns only mesh networks whose identifier contains this text. The API
        supports no server-side filter for this entity, so the filter is applied locally
        after the full list is received. Matching is a substring comparison; an asterisk is
        not a wildcard. If omitted, all mesh networks are returned.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML nodes sent by the firewall instead of PowerShell
        objects. The same filter applies, so both forms return the same set.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per mesh network with the
        properties MeshID, FrequencyBand, Description and AccessPointList. AccessPointList is
        always an array and holds one object per member with the properties AccessPoint and
        Role. Returns System.Xml.XmlElement when -AsXml is used, and an empty array when no
        mesh network is configured.

        .NOTES
        Use -AsXml when a field is missing from the standard output. The property mapping
        follows the element names the API documents for this entity.

        .EXAMPLE
        Get-SfosWirelessMeshNetwork

        Lists every mesh network on the firewall.

        .EXAMPLE
        Get-SfosWirelessMeshNetwork | Select-Object MeshID, FrequencyBand -ExpandProperty AccessPointList

        Shows the access points of each mesh network together with their role.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessmeshnetworks/wirelessmeshnetworks.html

        .LINK
        Get-SfosWirelessAccessPoint
#>
function Get-SfosWirelessMeshNetwork {
    [CmdletBinding()]
    param(
        [string]$MeshIDLike,

        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $inner = '<Get><WirelessMeshNetworks></WirelessMeshNetworks></Get>'

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve WirelessMeshNetworks objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessMeshNetworks' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/WirelessMeshNetworks[MeshID]' | ForEach-Object -Process { $_.Node }

    $objects = foreach ($node in @($nodes)) {
        $memberNodes = @($node.SelectNodes('AccessPoints/MeshNetwork'))

        [PSCustomObject]@{
            MeshID          = [string]$node.MeshID
            FrequencyBand   = [string]$node.FrequencyBand
            Description     = [string]$node.Description
            AccessPointList = @($memberNodes | ForEach-Object -Process {
                    [PSCustomObject]@{
                        AccessPoint = [string]$_.AccessPoint
                        Role        = [string]$_.Role
                    }
                })
        }
    }

    $objects = @($objects)
    if ($MeshIDLike) {
        $objects = @($objects | Where-Object -FilterScript { $_.MeshID -like "*$MeshIDLike*" })
    }

    if ($AsXml) {
        $keptIds = @($objects | ForEach-Object -Process { $_.MeshID })
        return @($nodes | Where-Object -FilterScript { $keptIds -contains $_.MeshID })
    }

    return $objects
}

<#
        .SYNOPSIS
        Reads the built-in local access point configuration from a Sophos Firewall.

        .DESCRIPTION
        Reads the radio configuration of the appliance's own wireless module under PROTECT >
        Wireless > Local access point. Use this cmdlet to check the country setting, the band
        and the channel the built-in radio uses. Returns PowerShell objects by default; use
        -AsXml for the raw XML nodes. The cmdlet only reads and requires an open connection
        from Connect-SfosFirewall, or the connection parameters supplied directly.

        There is no update cmdlet for the local access point in this module. Its fields
        control the radio itself, and the API replaces the whole object on a write, so an
        update built without a wireless-capable appliance to verify it against could silently
        change the country, band or transmission power. Change these values in the web
        console.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML nodes sent by the firewall instead of PowerShell
        objects.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per built-in radio with the
        properties Id, Country, Band, Channel, ChannelWidth, TXPower, AllowedChannels,
        ActiveChannels, MaxSSID, MeshAbility, DFSAbility, DynChan, BridgeToEthernet,
        BridgeToPort, Zone, NetworkList and Type. NetworkList is always an array. Returns
        System.Xml.XmlElement when -AsXml is used, and an empty array on an appliance without
        a built-in radio.

        .NOTES
        The channel of the built-in radio is reported in the element Channel, not in the
        band-specific element the API sample shows for a managed access point.

        .EXAMPLE
        Get-SfosWirelessLocalAP

        Reads the configuration of the appliance's built-in wireless module.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelesslocalap/wirelesslocalap.html

        .LINK
        Get-SfosWirelessAccessPoint
#>
function Get-SfosWirelessLocalAP {
    [CmdletBinding()]
    param(
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $inner = '<Get><WirelessLocalAP></WirelessLocalAP></Get>'

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve WirelessLocalAP objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessLocalAP' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/WirelessLocalAP[Id]' | ForEach-Object -Process { $_.Node }

    if ($AsXml) {
        return @($nodes)
    }

    $objects = foreach ($node in @($nodes)) {
        $networkNodes = @($node.SelectNodes('WirelessNetworks/Network'))

        [PSCustomObject]@{
            Id               = [string]$node.Id
            Country          = [string]$node.Country
            Band             = [string]$node.Band
            Channel          = [string]$node.Channel
            ChannelWidth     = [string]$node.ChannelWidth
            TXPower          = [string]$node.TXPower
            AllowedChannels  = [string]$node.AllowedChannels
            ActiveChannels   = [string]$node.ActiveChannels
            MaxSSID          = [string]$node.MaxSSID
            MeshAbility      = [string]$node.MeshAbility
            DFSAbility       = [string]$node.DFSAbility
            DynChan          = [string]$node.DynChan
            BridgeToEthernet = [string]$node.BridgeToEthernet
            BridgeToPort     = [string]$node.BridgeToPort
            Zone             = [string]$node.Zone
            NetworkList      = @($networkNodes | ForEach-Object -Process { [string]$_.InnerText })
            Type             = [string]$node.Type
        }
    }

    return @($objects)
}

<#
        .SYNOPSIS
        Reads the wireless protection global settings from a Sophos Firewall.

        .DESCRIPTION
        Reads the device-wide wireless protection settings under PROTECT > Wireless > Wireless
        settings: whether wireless protection is switched on at all, the notification timeout,
        and the RADIUS servers used by enterprise-mode wireless networks. Use this cmdlet to
        confirm the wireless subsystem is enabled before troubleshooting a network that does
        not come up. Returns a PowerShell-friendly object by default; use -AsXml for the raw
        XML node. The cmdlet only reads and requires an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly.

        There is no update cmdlet for these settings in this module. A write replaces the
        whole object, and the list of zones wireless protection is allowed in is accepted on
        a write but never returned on a read, so an update would clear that list with no way
        to restore it. Change these settings in the web console.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. If omitted, the value from the current
        connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER AsXml
        Optional. Returns the raw XML node sent by the firewall instead of a PowerShell
        object.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object with the properties
        EnableWirelessProtection, NotificationTimeout, RADIUSServer and
        SecondaryRADIUSServer. Returns System.Xml.XmlElement when -AsXml is used.

        .NOTES
        The zones wireless protection is allowed in are part of this configuration on the
        firewall but are not returned by the API, so they do not appear in the output. Read
        them in the web console.

        .EXAMPLE
        Get-SfosWirelessProtectionGlobalSettings

        Reads the device-wide wireless protection configuration.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/API/PROTECT/Wireless/wirelessglobalsetting/wirelessglobalsetting.html

        .LINK
        Get-SfosWirelessNetwork
#>
function Get-SfosWirelessProtectionGlobalSettings {
    # PSUseSingularNouns is suppressed on purpose: WirelessProtectionGlobalSettings is the
    # Sophos API root element itself, one settings object with no singular child.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'WirelessProtectionGlobalSettings is the Sophos API root element itself, a settings object with no singular child.')]
    [CmdletBinding()]
    param(
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $inner = '<Get><WirelessProtectionGlobalSettings></WirelessProtectionGlobalSettings></Get>'

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Failed to retrieve the wireless protection global settings: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'WirelessProtectionGlobalSettings' -Action 'get'

    $node = $XmlResponse.SelectSingleNode('/Response/WirelessProtectionGlobalSettings')
    if (-not $node) {
        throw 'The wireless protection global settings could not be retrieved from the firewall.'
    }

    if ($AsXml) {
        return $node
    }

    return [PSCustomObject]@{
        EnableWirelessProtection = [string]$node.EnableWirelessProtection
        NotificationTimeout      = [string]$node.NotificationTimeout
        RADIUSServer             = [string]$node.RADIUSServer
        SecondaryRADIUSServer    = [string]$node.secondaryRADIUSServer
    }
}

#endregion


# SophosFirewall.Wireless - notes that apply across the entities in this module.
#
# 1. A write to AdvancedConfiguration reports its status under the sub-block that was sent -
#    /Response/WalledGarden/Status, /Response/GeneralVoucherOptions/Status or
#    /Response/LoginPageCertificate/Status - never under the root element. Each Set-* in
#    this module therefore passes its own -ObjectName. A write that carries one sub-block
#    leaves the other two untouched.
# 2. The firewall identifies a wireless network by HardwareName for a delete. A delete sent
#    with <Name> answers with an empty status code and removes nothing.
# 3. The enabled state sent with a wireless network create is ignored; a new network is
#    always enabled. WirelessNetworkStatus is the only way to switch one off.
# 4. Every reference to a wireless network carries its HardwareName, never its Name: the
#    Name element of WirelessNetworkStatus, the member list of a WirelessGrouping and the
#    interface list of a Hotspot. Sent with the network name, the first answers 526 and the
#    other two 501. The cmdlets of this module speak the network name and translate in both
#    directions, which costs one extra read per call.
# 5. Two fields are accepted on a write but never returned on a read, so no Set-* in this
#    module can preserve them: the schedule of a wireless network with time-based access,
#    and the zone list of the wireless protection global settings - the reason that entity
#    has a read cmdlet only.
# 6. A time quota, data volume or voucher retention period of 0 reads back as "no limit" but
#    is refused when written. Those fields are omitted rather than zeroed, so a plain
#    read-modify-write does not fail on exactly the objects it is meant to protect.
# 7. HostnameType takes the literal string 'None (IP Address)', spaces and parentheses
#    included.
# 8. An interface carries at most one hotspot. A second one on the same interface is refused
#    with 541.
