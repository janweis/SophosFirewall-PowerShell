#requires -Version 5.1
#requires -Modules @{ ModuleName = 'SophosFirewall.Core'; ModuleVersion = '1.4.0' }
<#
        .SYNOPSIS
        Manages firewall rules, rule groups, NAT rules and SSL/TLS inspection on a Sophos Firewall.

        .DESCRIPTION
        Provides cmdlets for the PROTECT > Rules and policies area of the Sophos XGS / SFOS 22.0
        API. The module covers firewall rules (including the network policy subtree), firewall
        rule groups with member management, NAT rules, SSL/TLS inspection rules, and the SSL/TLS
        inspection settings, which the API models as a single unnamed object with no create or
        delete operation.

        Every Set-* cmdlet reads the current object first and writes it back complete, so a call
        that changes one field does not clear the others. Use Connect-SfosFirewall once per
        session; the cmdlets in this module then use that connection without repeating the
        connection parameters.

        The API element for a firewall rule is FirewallRule, even though the web admin and the
        documentation call the same object a security policy. All three policy types are
        supported - Network, User and HTTPBased - each with its own builder cmdlet for the
        policy subtree. A rule placed at Position Bottom is stored as After the last existing
        rule, so a later read shows After, not Bottom.

        Total Functions: 41 (23 exported, 18 internal helpers) - see README.md for the full
        cmdlet table.

        .EXAMPLE
        Connect-SfosFirewall -Firewall "192.168.1.1" -Credential (Get-Credential) -SkipCertificateCheck
        Get-SfosFirewallRule | Format-Table Name, Status, Position, PolicyType

        Connects to the firewall and lists the firewall rules in evaluation order.

        .EXAMPLE
        $policy = New-SfosFirewallRuleNetworkPolicy -Action Accept -SourceZone LAN -DestinationZone WAN
        New-SfosFirewallRule -Name "Allow-LAN-to-WAN" -Status Disable -Position Bottom -PolicyType Network -NetworkPolicy $policy

        Builds a network policy and creates a disabled firewall rule at the bottom of the list.

        .EXAMPLE
        New-SfosFirewallRuleGroup -Name "Outbound" -Members "Allow-LAN-to-WAN"
        (Get-SfosFirewallRuleGroup -NameLike "Outbound").SecurityPolicyList

        Creates a firewall rule group and lists its member rules.

        .EXAMPLE
        Get-SfosSSLTLSInspectionSettings

        Reads the SSL/TLS inspection settings of the current connection.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Connect-SfosFirewall

        .LINK
        Get-SfosFirewallRule

        .LINK
        Get-SfosNATRule
#>

# Helper functions are provided by SophosFirewall.Core module
# Module dependency is handled via RequiredModules in .psd1

#region FirewallRule

# --- FirewallRule ---
#
# The web admin and the documentation call this object a security policy; the wire element
# is FirewallRule. A root element of SecurityPolicy is rejected by the firewall.
#
# Position and rule order are the most sensitive property of this entity: the firewall
# replaces the whole object on an update, so a request that omits Position/After/Before moves
# the rule and reorders the rulebase. Every write cmdlet below therefore funnels through
# ConvertTo-SfosFirewallRuleXml with a fully resolved rule object, and every Set-* reads the
# current object first and preserves Position/After/Before unless the caller overrides them.
#
# <Status> here is a data field (whether the rule is active), not an API status. A status
# node is recognised by a code attribute, or by its parent having no <Name>; the six
# <FirewallRule><Status>Enable</Status> siblings have neither, so they are read as data.
#
# PolicyType has three values: Network, User and HTTPBased, each with its own subtree
# (NetworkPolicy, UserPolicy, HTTPBasedPolicy). All three are implemented; Get-SfosFirewallRule
# fills the property matching the rule's type and leaves the other two $null.
#
# A UserPolicy carries every NetworkPolicy field plus MatchIdentity, ShowCaptivePortal,
# Identity, DataAccounting, WebFilterInternetScheme and ApplicationControlInternetScheme, so
# both subtrees share one field builder.
#
# HostedAddress of an HTTPBasedPolicy takes the interface host the firewall itself keeps for
# the listening interface, written with a leading hash (#Port2). An interface name without it,
# an IP host or a plain address is refused with 501 and an empty InvalidParams list, and so is
# an HTTPBasedPolicy without AccessPaths - the two conditions have to be met together.

<#
.SYNOPSIS
    Builds an XML list wrapper for a policy subtree. Internal helper, not exported.

.DESCRIPTION
    Wraps the given values in one repeated child element inside a list element, escaping every
    value. Returns an empty string when no value remains, so the caller can leave the wrapper
    out entirely instead of sending it empty.

.PARAMETER ListElement
    Name of the surrounding list element, for example SourceZones. Pass an empty string to get
    the repeated child elements without a wrapper.

.PARAMETER ItemElement
    Name of the repeated child element, for example Zone.

.PARAMETER Value
    The values to place in the list. Empty entries are skipped.
#>
function ConvertTo-SfosFirewallRuleListXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$ListElement,

        [Parameter(Mandatory)]
        [string]$ItemElement,

        [AllowNull()]
        [object]$Value
    )

    $items = ''
    foreach ($entry in @($Value)) {
        if (-not $entry) {
            continue
        }
        $items += "<$ItemElement>$(ConvertTo-SfosXmlEscaped -Text ([string]$entry))</$ItemElement>"
    }

    if (-not $items -or -not $ListElement) {
        return $items
    }

    return "<$ListElement>$items</$ListElement>"
}

<#
.SYNOPSIS
    Builds the <Exclusions> XML of a NetworkPolicy or UserPolicy. Internal helper, not exported.

.DESCRIPTION
    Converts the five exclusion lists of a policy object into the Exclusions fragment. Returns
    an empty string when every list is empty, so a rule without exclusions omits the element
    instead of sending it empty.

.PARAMETER Policy
    Policy object with the ExclusionSourceZoneList, ExclusionDestinationZoneList,
    ExclusionSourceNetworkList, ExclusionDestinationNetworkList and ExclusionServiceList
    properties.
#>
function ConvertTo-SfosFirewallRuleExclusionsXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Policy
    )

    $inner = (ConvertTo-SfosFirewallRuleListXml -ListElement 'SourceZones' -ItemElement 'Zone' -Value $Policy.ExclusionSourceZoneList) +
    (ConvertTo-SfosFirewallRuleListXml -ListElement 'DestinationZones' -ItemElement 'Zone' -Value $Policy.ExclusionDestinationZoneList) +
    (ConvertTo-SfosFirewallRuleListXml -ListElement 'SourceNetworks' -ItemElement 'Network' -Value $Policy.ExclusionSourceNetworkList) +
    (ConvertTo-SfosFirewallRuleListXml -ListElement 'DestinationNetworks' -ItemElement 'Network' -Value $Policy.ExclusionDestinationNetworkList) +
    (ConvertTo-SfosFirewallRuleListXml -ListElement 'Services' -ItemElement 'Service' -Value $Policy.ExclusionServiceList)

    if (-not $inner) {
        return ''
    }

    return "<Exclusions>$inner</Exclusions>"
}

<#
.SYNOPSIS
    Builds the fields a NetworkPolicy and a UserPolicy share. Internal helper, not exported.

.DESCRIPTION
    Converts the traffic-matching and security fields both policy subtrees carry into the XML
    fragment the firewall expects inside NetworkPolicy or UserPolicy. Every value is escaped
    here. The list wrappers (SourceZones, SourceNetworks, DestinationZones,
    DestinationNetworks, Services, Exclusions) are only emitted when the list is non-empty; a
    rule with no source or destination zones omits the wrapper entirely rather than sending it
    empty.

.PARAMETER Policy
    Policy object with Action, LogTraffic, SkipLocalDestined, SourceZoneList,
    SourceNetworkList, DestinationZoneList, Schedule, ServiceList, DestinationNetworkList, the
    five Exclusion lists, DSCPMarking, WebFilter, WebCategoryBaseQoSPolicy, BlockQuickQuic,
    ScanVirus, ZeroDayProtection, ProxyMode, DecryptHTTPS, ApplicationControl,
    ApplicationBaseQoSPolicy, IntrusionPrevention, NDRActiveThreatIntelligence,
    TrafficShappingPolicy, ScanSMTP, ScanSMTPS, ScanIMAP, ScanIMAPS, ScanPOP3, ScanPOP3S,
    ScanFTP, SourceSecurityHeartbeat, MinimumSourceHBPermitted, DestSecurityHeartbeat and
    MinimumDestinationHBPermitted properties.
#>
function ConvertTo-SfosFirewallRuleTrafficPolicyFieldXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$Policy
    )

    $actionEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.Action)
    $logTrafficEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.LogTraffic)
    $skipLocalEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.SkipLocalDestined)
    $scheduleEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.Schedule)
    $dscpEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.DSCPMarking)
    $webFilterEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.WebFilter)
    $webQosEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.WebCategoryBaseQoSPolicy)
    $blockQuicEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.BlockQuickQuic)
    $scanVirusEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ScanVirus)
    $zeroDayEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ZeroDayProtection)
    $proxyModeEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ProxyMode)
    $decryptHttpsEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.DecryptHTTPS)
    $appControlEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ApplicationControl)
    $appQosEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ApplicationBaseQoSPolicy)
    $ipsEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.IntrusionPrevention)
    $ndrEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.NDRActiveThreatIntelligence)
    # Wire element is misspelled "TrafficShappingPolicy" (extra 'p') on a live firewall,
    # unlike the correctly spelled "TrafficShapingPolicy" in the vendor doc's attribute
    # table; sending the documented name would land on an unknown element and the field
    # would not be set. The wire spelling wins. HTTPBasedPolicy is the exception - that
    # subtree really does carry TrafficShapingPolicy.
    $trafficShapingEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.TrafficShappingPolicy)
    $scanSmtpEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ScanSMTP)
    $scanSmtpsEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ScanSMTPS)
    $scanImapEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ScanIMAP)
    $scanImapsEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ScanIMAPS)
    $scanPop3Esc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ScanPOP3)
    $scanPop3sEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ScanPOP3S)
    $scanFtpEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.ScanFTP)
    $srcHbEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.SourceSecurityHeartbeat)
    $minSrcHbEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.MinimumSourceHBPermitted)
    $dstHbEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.DestSecurityHeartbeat)
    $minDstHbEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Policy.MinimumDestinationHBPermitted)

    $sourceZonesXml = ConvertTo-SfosFirewallRuleListXml -ListElement 'SourceZones' -ItemElement 'Zone' -Value $Policy.SourceZoneList
    $sourceNetworksXml = ConvertTo-SfosFirewallRuleListXml -ListElement 'SourceNetworks' -ItemElement 'Network' -Value $Policy.SourceNetworkList
    $destZonesXml = ConvertTo-SfosFirewallRuleListXml -ListElement 'DestinationZones' -ItemElement 'Zone' -Value $Policy.DestinationZoneList
    $servicesXml = ConvertTo-SfosFirewallRuleListXml -ListElement 'Services' -ItemElement 'Service' -Value $Policy.ServiceList
    $destNetworksXml = ConvertTo-SfosFirewallRuleListXml -ListElement 'DestinationNetworks' -ItemElement 'Network' -Value $Policy.DestinationNetworkList
    $exclusionsXml = ConvertTo-SfosFirewallRuleExclusionsXml -Policy $Policy

    return "<Action>$actionEsc</Action><LogTraffic>$logTrafficEsc</LogTraffic><SkipLocalDestined>$skipLocalEsc</SkipLocalDestined>$sourceZonesXml$sourceNetworksXml$destZonesXml<Schedule>$scheduleEsc</Schedule>$servicesXml$destNetworksXml$exclusionsXml<DSCPMarking>$dscpEsc</DSCPMarking><WebFilter>$webFilterEsc</WebFilter><WebCategoryBaseQoSPolicy>$webQosEsc</WebCategoryBaseQoSPolicy><BlockQuickQuic>$blockQuicEsc</BlockQuickQuic><ScanVirus>$scanVirusEsc</ScanVirus><ZeroDayProtection>$zeroDayEsc</ZeroDayProtection><ProxyMode>$proxyModeEsc</ProxyMode><DecryptHTTPS>$decryptHttpsEsc</DecryptHTTPS><ApplicationControl>$appControlEsc</ApplicationControl><ApplicationBaseQoSPolicy>$appQosEsc</ApplicationBaseQoSPolicy><IntrusionPrevention>$ipsEsc</IntrusionPrevention><NDRActiveThreatIntelligence>$ndrEsc</NDRActiveThreatIntelligence><TrafficShappingPolicy>$trafficShapingEsc</TrafficShappingPolicy><ScanSMTP>$scanSmtpEsc</ScanSMTP><ScanSMTPS>$scanSmtpsEsc</ScanSMTPS><ScanIMAP>$scanImapEsc</ScanIMAP><ScanIMAPS>$scanImapsEsc</ScanIMAPS><ScanPOP3>$scanPop3Esc</ScanPOP3><ScanPOP3S>$scanPop3sEsc</ScanPOP3S><ScanFTP>$scanFtpEsc</ScanFTP><SourceSecurityHeartbeat>$srcHbEsc</SourceSecurityHeartbeat><MinimumSourceHBPermitted>$minSrcHbEsc</MinimumSourceHBPermitted><DestSecurityHeartbeat>$dstHbEsc</DestSecurityHeartbeat><MinimumDestinationHBPermitted>$minDstHbEsc</MinimumDestinationHBPermitted>"
}

<#
.SYNOPSIS
    Builds the <NetworkPolicy> XML for a FirewallRule. Internal helper, not exported.

.DESCRIPTION
    Converts a NetworkPolicy object (as produced by New-SfosFirewallRuleNetworkPolicy or
    returned by Get-SfosFirewallRule) into the NetworkPolicy fragment the firewall expects
    inside a FirewallRule entity. Every value is escaped here.

.PARAMETER NetworkPolicy
    NetworkPolicy object with the property shape Get-SfosFirewallRule returns.
#>
function ConvertTo-SfosFirewallRuleNetworkPolicyXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$NetworkPolicy
    )

    return "<NetworkPolicy>$(ConvertTo-SfosFirewallRuleTrafficPolicyFieldXml -Policy $NetworkPolicy)</NetworkPolicy>"
}

<#
.SYNOPSIS
    Builds the <UserPolicy> XML for a FirewallRule. Internal helper, not exported.

.DESCRIPTION
    Converts a UserPolicy object (as produced by New-SfosFirewallRuleUserPolicy or returned by
    Get-SfosFirewallRule) into the UserPolicy fragment the firewall expects inside a
    FirewallRule entity. A UserPolicy carries every NetworkPolicy field plus the identity
    fields; the Identity wrapper is only emitted when at least one member is present.

.PARAMETER UserPolicy
    UserPolicy object with the property shape Get-SfosFirewallRule returns.
#>
function ConvertTo-SfosFirewallRuleUserPolicyXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$UserPolicy
    )

    $sharedXml = ConvertTo-SfosFirewallRuleTrafficPolicyFieldXml -Policy $UserPolicy

    $matchIdentityEsc = ConvertTo-SfosXmlEscaped -Text ([string]$UserPolicy.MatchIdentity)
    $captivePortalEsc = ConvertTo-SfosXmlEscaped -Text ([string]$UserPolicy.ShowCaptivePortal)
    $dataAccountingEsc = ConvertTo-SfosXmlEscaped -Text ([string]$UserPolicy.DataAccounting)
    $webSchemeEsc = ConvertTo-SfosXmlEscaped -Text ([string]$UserPolicy.WebFilterInternetScheme)
    $appSchemeEsc = ConvertTo-SfosXmlEscaped -Text ([string]$UserPolicy.ApplicationControlInternetScheme)
    $identityXml = ConvertTo-SfosFirewallRuleListXml -ListElement 'Identity' -ItemElement 'Member' -Value $UserPolicy.IdentityList

    return "<UserPolicy>$sharedXml<MatchIdentity>$matchIdentityEsc</MatchIdentity><ShowCaptivePortal>$captivePortalEsc</ShowCaptivePortal><DataAccounting>$dataAccountingEsc</DataAccounting><WebFilterInternetScheme>$webSchemeEsc</WebFilterInternetScheme><ApplicationControlInternetScheme>$appSchemeEsc</ApplicationControlInternetScheme>$identityXml</UserPolicy>"
}

<#
.SYNOPSIS
    Builds the <HTTPBasedPolicy> XML for a FirewallRule. Internal helper, not exported.

.DESCRIPTION
    Converts an HTTPBasedPolicy object (as produced by New-SfosFirewallRuleHTTPBasedPolicy or
    returned by Get-SfosFirewallRule) into the HTTPBasedPolicy fragment the firewall expects
    inside a FirewallRule entity. Every value is escaped here. Site path routes and exceptions
    are written back complete, so an update preserves the paths and exceptions that were read
    from the rule.

.PARAMETER HTTPBasedPolicy
    HTTPBasedPolicy object with the property shape Get-SfosFirewallRule returns.
#>
function ConvertTo-SfosFirewallRuleHTTPBasedPolicyXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$HTTPBasedPolicy
    )

    $hostedAddressEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.HostedAddress)
    $httpsEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.HTTPS)
    $certificateEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.Certificate)
    $listenPortEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.ListenPort)
    $redirectHttpEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.RedirectHTTP)
    $protocolSecurityEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.ProtocolSecurity)
    $compressionEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.CompressionSupport)
    $rewriteHtmlEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.RewriteHTML)
    $rewriteCookiesEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.RewriteCookies)
    $passHostHeaderEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.PassHostHeader)
    $ipsEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.IntrusionPrevention)
    $ndrEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.NDRActiveThreatIntelligence)
    # Spelled correctly here, unlike the TrafficShappingPolicy element of NetworkPolicy and
    # UserPolicy. Each spelling is the wire form of its own subtree.
    $trafficShapingEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.TrafficShapingPolicy)
    $responseFieldSizeEsc = ConvertTo-SfosXmlEscaped -Text ([string]$HTTPBasedPolicy.ResponseFieldSize)

    $domainsXml = ConvertTo-SfosFirewallRuleListXml -ListElement 'Domains' -ItemElement 'Domain' -Value $HTTPBasedPolicy.DomainList

    $accessPathItems = ''
    foreach ($accessPath in @($HTTPBasedPolicy.AccessPathList)) {
        if (-not $accessPath) {
            continue
        }

        $pathXml = ConvertTo-SfosFirewallRuleListXml -ListElement '' -ItemElement 'path' -Value $accessPath.Path
        if (-not $pathXml) {
            throw "The HTTPBasedPolicy access path list contains an entry without a Path value. Every site path route needs a Path, for example '/'."
        }

        $accessPathInner = $pathXml
        $accessPathInner += ConvertTo-SfosFirewallRuleListXml -ListElement '' -ItemElement 'backend' -Value $accessPath.Backend
        $accessPathInner += "<be_path>$(ConvertTo-SfosXmlEscaped -Text ([string]$accessPath.BackendPath))</be_path>"
        $accessPathInner += "<auth_profile>$(ConvertTo-SfosXmlEscaped -Text ([string]$accessPath.AuthenticationProfile))</auth_profile>"
        $accessPathInner += ConvertTo-SfosFirewallRuleListXml -ListElement '' -ItemElement 'allowed_networks' -Value $accessPath.AllowedNetworkList
        $accessPathInner += ConvertTo-SfosFirewallRuleListXml -ListElement '' -ItemElement 'denied_networks' -Value $accessPath.DeniedNetworkList
        $accessPathInner += ConvertTo-SfosFirewallRuleListXml -ListElement '' -ItemElement 'blocked_countries' -Value $accessPath.BlockedCountryList
        $accessPathInner += "<block_unknown_country>$(ConvertTo-SfosXmlEscaped -Text ([string]$accessPath.BlockUnknownCountry))</block_unknown_country>"
        $accessPathInner += "<stickysession_status>$(ConvertTo-SfosXmlEscaped -Text ([string]$accessPath.StickySessionStatus))</stickysession_status>"
        $accessPathInner += "<hot_standby>$(ConvertTo-SfosXmlEscaped -Text ([string]$accessPath.HotStandby))</hot_standby>"
        $accessPathInner += "<websocket_passthrough>$(ConvertTo-SfosXmlEscaped -Text ([string]$accessPath.WebsocketPassthrough))</websocket_passthrough>"

        $accessPathItems += "<AccessPath>$accessPathInner</AccessPath>"
    }

    $accessPathsXml = ''
    if ($accessPathItems) {
        $accessPathsXml = "<AccessPaths>$accessPathItems</AccessPaths>"
    }

    $exceptionItems = ''
    foreach ($exception in @($HTTPBasedPolicy.ExceptionList)) {
        if (-not $exception) {
            continue
        }

        $exceptionInner = ConvertTo-SfosFirewallRuleListXml -ListElement '' -ItemElement 'path' -Value $exception.PathList
        $exceptionInner += ConvertTo-SfosFirewallRuleListXml -ListElement '' -ItemElement 'source' -Value $exception.SourceList
        $exceptionInner += "<op>$(ConvertTo-SfosXmlEscaped -Text ([string]$exception.Operator))</op>"
        $exceptionInner += ConvertTo-SfosFirewallRuleListXml -ListElement '' -ItemElement 'skip_threats_filter_categories' -Value $exception.SkipThreatFilterCategoryList
        $exceptionInner += "<skipav>$(ConvertTo-SfosXmlEscaped -Text ([string]$exception.SkipAntiVirus))</skipav>"
        $exceptionInner += "<skipbadclients>$(ConvertTo-SfosXmlEscaped -Text ([string]$exception.SkipBadClients))</skipbadclients>"
        $exceptionInner += "<skipcookie>$(ConvertTo-SfosXmlEscaped -Text ([string]$exception.SkipCookieSigning))</skipcookie>"
        $exceptionInner += "<skipform>$(ConvertTo-SfosXmlEscaped -Text ([string]$exception.SkipFormHardening))</skipform>"
        $exceptionInner += "<skipurl>$(ConvertTo-SfosXmlEscaped -Text ([string]$exception.SkipUrlHardening))</skipurl>"
        $exceptionInner += "<skiphtmlrewrite>$(ConvertTo-SfosXmlEscaped -Text ([string]$exception.SkipHtmlRewrite))</skiphtmlrewrite>"
        $exceptionInner += "<skipform_missingtoken>$(ConvertTo-SfosXmlEscaped -Text ([string]$exception.SkipFormMissingToken))</skipform_missingtoken>"

        $exceptionItems += "<Exception>$exceptionInner</Exception>"
    }

    $exceptionsXml = ''
    if ($exceptionItems) {
        $exceptionsXml = "<Exceptions>$exceptionItems</Exceptions>"
    }

    return "<HTTPBasedPolicy><HostedAddress>$hostedAddressEsc</HostedAddress><HTTPS>$httpsEsc</HTTPS><Certificate>$certificateEsc</Certificate><ListenPort>$listenPortEsc</ListenPort><RedirectHTTP>$redirectHttpEsc</RedirectHTTP>$domainsXml$accessPathsXml$exceptionsXml<ProtocolSecurity>$protocolSecurityEsc</ProtocolSecurity><CompressionSupport>$compressionEsc</CompressionSupport><RewriteHTML>$rewriteHtmlEsc</RewriteHTML><RewriteCookies>$rewriteCookiesEsc</RewriteCookies><PassHostHeader>$passHostHeaderEsc</PassHostHeader><IntrusionPrevention>$ipsEsc</IntrusionPrevention><NDRActiveThreatIntelligence>$ndrEsc</NDRActiveThreatIntelligence><TrafficShapingPolicy>$trafficShapingEsc</TrafficShapingPolicy><ResponseFieldSize>$responseFieldSizeEsc</ResponseFieldSize></HTTPBasedPolicy>"
}

<#
.SYNOPSIS
    Reads a list of element values out of a policy node. Internal helper, not exported.

.DESCRIPTION
    Returns the text of every element the relative XPath selects, as a string array. Returns an
    empty array when the node or the elements are absent, so a missing list never becomes $null.

.PARAMETER Node
    The XML element to read from.

.PARAMETER XPath
    Relative XPath of the elements to read, for example SourceZones/Zone.
#>
function Get-SfosFirewallRuleNodeValueList {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [System.Xml.XmlElement]$Node,

        [Parameter(Mandatory)]
        [string]$XPath
    )

    $values = @()
    if ($null -ne $Node) {
        foreach ($valueNode in @($Node.SelectNodes($XPath))) {
            if ($valueNode.InnerText) {
                $values += [string]$valueNode.InnerText
            }
        }
    }

    return [string[]]$values
}

<#
.SYNOPSIS
    Converts a NetworkPolicy or UserPolicy node into an object. Internal helper, not exported.

.DESCRIPTION
    Reads the fields a NetworkPolicy and a UserPolicy have in common out of the XML the
    firewall returns and produces the object shape the builder cmdlets and the XML writers
    expect. Missing lists become empty arrays, never $null.

.PARAMETER PolicyNode
    The NetworkPolicy or UserPolicy element of a FirewallRule.
#>
function ConvertFrom-SfosFirewallRuleTrafficPolicyNode {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [System.Xml.XmlElement]$PolicyNode
    )

    return [PSCustomObject]@{
        Action                          = [string]$PolicyNode.Action
        LogTraffic                      = [string]$PolicyNode.LogTraffic
        SkipLocalDestined               = [string]$PolicyNode.SkipLocalDestined
        SourceZoneList                  = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'SourceZones/Zone'
        SourceNetworkList               = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'SourceNetworks/Network'
        DestinationZoneList             = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'DestinationZones/Zone'
        Schedule                        = [string]$PolicyNode.Schedule
        ServiceList                     = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'Services/Service'
        DestinationNetworkList          = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'DestinationNetworks/Network'
        ExclusionSourceZoneList         = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'Exclusions/SourceZones/Zone'
        ExclusionSourceNetworkList      = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'Exclusions/SourceNetworks/Network'
        ExclusionDestinationZoneList    = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'Exclusions/DestinationZones/Zone'
        ExclusionDestinationNetworkList = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'Exclusions/DestinationNetworks/Network'
        ExclusionServiceList            = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'Exclusions/Services/Service'
        DSCPMarking                     = [string]$PolicyNode.DSCPMarking
        WebFilter                       = [string]$PolicyNode.WebFilter
        WebCategoryBaseQoSPolicy        = [string]$PolicyNode.WebCategoryBaseQoSPolicy
        BlockQuickQuic                  = [string]$PolicyNode.BlockQuickQuic
        ScanVirus                       = [string]$PolicyNode.ScanVirus
        ZeroDayProtection               = [string]$PolicyNode.ZeroDayProtection
        ProxyMode                       = [string]$PolicyNode.ProxyMode
        DecryptHTTPS                    = [string]$PolicyNode.DecryptHTTPS
        ApplicationControl              = [string]$PolicyNode.ApplicationControl
        ApplicationBaseQoSPolicy        = [string]$PolicyNode.ApplicationBaseQoSPolicy
        IntrusionPrevention             = [string]$PolicyNode.IntrusionPrevention
        NDRActiveThreatIntelligence     = [string]$PolicyNode.NDRActiveThreatIntelligence
        # See ConvertTo-SfosFirewallRuleTrafficPolicyFieldXml: the wire element is
        # genuinely misspelled "TrafficShappingPolicy" on this firewall.
        TrafficShappingPolicy           = [string]$PolicyNode.TrafficShappingPolicy
        ScanSMTP                        = [string]$PolicyNode.ScanSMTP
        ScanSMTPS                       = [string]$PolicyNode.ScanSMTPS
        ScanIMAP                        = [string]$PolicyNode.ScanIMAP
        ScanIMAPS                       = [string]$PolicyNode.ScanIMAPS
        ScanPOP3                        = [string]$PolicyNode.ScanPOP3
        ScanPOP3S                       = [string]$PolicyNode.ScanPOP3S
        ScanFTP                         = [string]$PolicyNode.ScanFTP
        SourceSecurityHeartbeat         = [string]$PolicyNode.SourceSecurityHeartbeat
        MinimumSourceHBPermitted        = [string]$PolicyNode.MinimumSourceHBPermitted
        DestSecurityHeartbeat           = [string]$PolicyNode.DestSecurityHeartbeat
        MinimumDestinationHBPermitted   = [string]$PolicyNode.MinimumDestinationHBPermitted
    }
}

<#
.SYNOPSIS
    Converts a UserPolicy node into an object. Internal helper, not exported.

.DESCRIPTION
    Reads a UserPolicy element into the object shape New-SfosFirewallRuleUserPolicy produces:
    every NetworkPolicy field plus the identity fields.

.PARAMETER PolicyNode
    The UserPolicy element of a FirewallRule.
#>
function ConvertFrom-SfosFirewallRuleUserPolicyNode {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [System.Xml.XmlElement]$PolicyNode
    )

    $policy = ConvertFrom-SfosFirewallRuleTrafficPolicyNode -PolicyNode $PolicyNode

    Add-Member -InputObject $policy -MemberType NoteProperty -Name 'MatchIdentity' -Value ([string]$PolicyNode.MatchIdentity)
    Add-Member -InputObject $policy -MemberType NoteProperty -Name 'ShowCaptivePortal' -Value ([string]$PolicyNode.ShowCaptivePortal)
    Add-Member -InputObject $policy -MemberType NoteProperty -Name 'DataAccounting' -Value ([string]$PolicyNode.DataAccounting)
    Add-Member -InputObject $policy -MemberType NoteProperty -Name 'WebFilterInternetScheme' -Value ([string]$PolicyNode.WebFilterInternetScheme)
    Add-Member -InputObject $policy -MemberType NoteProperty -Name 'ApplicationControlInternetScheme' -Value ([string]$PolicyNode.ApplicationControlInternetScheme)
    Add-Member -InputObject $policy -MemberType NoteProperty -Name 'IdentityList' -Value (Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'Identity/Member')

    return $policy
}

<#
.SYNOPSIS
    Converts an HTTPBasedPolicy node into an object. Internal helper, not exported.

.DESCRIPTION
    Reads an HTTPBasedPolicy element into the object shape New-SfosFirewallRuleHTTPBasedPolicy
    produces, including the site path routes and the exception list, so a Set-SfosFirewallRule
    can write them back unchanged.

.PARAMETER PolicyNode
    The HTTPBasedPolicy element of a FirewallRule.
#>
function ConvertFrom-SfosFirewallRuleHTTPBasedPolicyNode {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [System.Xml.XmlElement]$PolicyNode
    )

    $accessPaths = @()
    foreach ($pathNode in @($PolicyNode.SelectNodes('AccessPaths/AccessPath'))) {
        $accessPaths += [PSCustomObject]@{
            Path                  = Get-SfosFirewallRuleNodeValueList -Node $pathNode -XPath 'path'
            Backend               = Get-SfosFirewallRuleNodeValueList -Node $pathNode -XPath 'backend'
            BackendPath           = [string]$pathNode.be_path
            AuthenticationProfile = [string]$pathNode.auth_profile
            AllowedNetworkList    = Get-SfosFirewallRuleNodeValueList -Node $pathNode -XPath 'allowed_networks'
            DeniedNetworkList     = Get-SfosFirewallRuleNodeValueList -Node $pathNode -XPath 'denied_networks'
            BlockedCountryList    = Get-SfosFirewallRuleNodeValueList -Node $pathNode -XPath 'blocked_countries'
            BlockUnknownCountry   = [string]$pathNode.block_unknown_country
            StickySessionStatus   = [string]$pathNode.stickysession_status
            HotStandby            = [string]$pathNode.hot_standby
            WebsocketPassthrough  = [string]$pathNode.websocket_passthrough
        }
    }

    $exceptions = @()
    foreach ($exceptionNode in @($PolicyNode.SelectNodes('Exceptions/Exception'))) {
        $exceptions += [PSCustomObject]@{
            PathList                    = Get-SfosFirewallRuleNodeValueList -Node $exceptionNode -XPath 'path'
            SourceList                  = Get-SfosFirewallRuleNodeValueList -Node $exceptionNode -XPath 'source'
            Operator                    = [string]$exceptionNode.op
            SkipThreatFilterCategoryList = Get-SfosFirewallRuleNodeValueList -Node $exceptionNode -XPath 'skip_threats_filter_categories'
            SkipAntiVirus               = [string]$exceptionNode.skipav
            SkipBadClients              = [string]$exceptionNode.skipbadclients
            SkipCookieSigning           = [string]$exceptionNode.skipcookie
            SkipFormHardening           = [string]$exceptionNode.skipform
            SkipUrlHardening            = [string]$exceptionNode.skipurl
            SkipHtmlRewrite             = [string]$exceptionNode.skiphtmlrewrite
            SkipFormMissingToken        = [string]$exceptionNode.skipform_missingtoken
        }
    }

    return [PSCustomObject]@{
        HostedAddress               = [string]$PolicyNode.HostedAddress
        HTTPS                       = [string]$PolicyNode.HTTPS
        Certificate                 = [string]$PolicyNode.Certificate
        ListenPort                  = [string]$PolicyNode.ListenPort
        RedirectHTTP                = [string]$PolicyNode.RedirectHTTP
        DomainList                  = Get-SfosFirewallRuleNodeValueList -Node $PolicyNode -XPath 'Domains/Domain'
        AccessPathList              = [array]$accessPaths
        ExceptionList               = [array]$exceptions
        ProtocolSecurity            = [string]$PolicyNode.ProtocolSecurity
        CompressionSupport          = [string]$PolicyNode.CompressionSupport
        RewriteHTML                 = [string]$PolicyNode.RewriteHTML
        RewriteCookies              = [string]$PolicyNode.RewriteCookies
        PassHostHeader              = [string]$PolicyNode.PassHostHeader
        IntrusionPrevention         = [string]$PolicyNode.IntrusionPrevention
        NDRActiveThreatIntelligence = [string]$PolicyNode.NDRActiveThreatIntelligence
        TrafficShapingPolicy        = [string]$PolicyNode.TrafficShapingPolicy
        ResponseFieldSize           = [string]$PolicyNode.ResponseFieldSize
        # Reported by the appliance, not configurable: whether the listening interface and the
        # web servers behind the rule are currently reachable. Read here so the caller sees
        # them; never sent back, because an update would only echo a stale state.
        InterfaceUnavailable        = [string]$PolicyNode.InterfaceUnavailable
        BackendsUnavailable         = [string]$PolicyNode.BackendsUnavailable
    }
}

<#
.SYNOPSIS
    Builds the <Set> inner XML for a FirewallRule entity. Internal helper, not exported.

.DESCRIPTION
    Builds the complete Set request body for a FirewallRule entity, so New-SfosFirewallRule
    and Set-SfosFirewallRule send an identical, complete entity body. Takes a fully resolved
    rule object with the same property shape Get-SfosFirewallRule returns, and escapes every
    value.

    The firewall replaces the whole entity on an update: any element this function does not
    emit is cleared, Position and After/Before included. The caller merges in every field it
    wants preserved, in particular Position, After and Before, before calling this function;
    nothing is read back here.

    The subtree matching PolicyType is emitted: NetworkPolicy, UserPolicy or HTTPBasedPolicy.
    A rule whose matching subtree is missing throws rather than sending an empty one, because
    the firewall would answer 200 and store a rule that matches nothing.

.PARAMETER Operation
    add or update, passed straight to the Set operation attribute.

.PARAMETER Rule
    Fully resolved rule object with Name, Description, IPFamily, Status, Position, Section,
    After, Before, PolicyType and the policy subtree property matching PolicyType.
#>
function ConvertTo-SfosFirewallRuleXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('add', 'update')]
        [string]$Operation,

        [Parameter(Mandatory)]
        [PSCustomObject]$Rule
    )

    $nameEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Name)
    $descEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Description)
    $ipFamilyEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.IPFamily)
    $statusEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Status)
    $positionEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Position)
    $policyTypeEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.PolicyType)

    $sectionXml = ''
    if ($Rule.Section) {
        $sectionXml = "<Section>$(ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Section))</Section>"
    }

    $afterBeforeXml = ''
    if ($Rule.Position -eq 'After' -and $Rule.After) {
        $afterBeforeXml = "<After><Name>$(ConvertTo-SfosXmlEscaped -Text ([string]$Rule.After))</Name></After>"
    }
    elseif ($Rule.Position -eq 'Before' -and $Rule.Before) {
        $afterBeforeXml = "<Before><Name>$(ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Before))</Name></Before>"
    }

    switch ($Rule.PolicyType) {
        'Network' {
            if (-not $Rule.NetworkPolicy) {
                throw "The FirewallRule object '$($Rule.Name)' has PolicyType Network but no NetworkPolicy. Build one with New-SfosFirewallRuleNetworkPolicy."
            }
            $policyXml = ConvertTo-SfosFirewallRuleNetworkPolicyXml -NetworkPolicy $Rule.NetworkPolicy
        }
        'User' {
            if (-not $Rule.UserPolicy) {
                throw "The FirewallRule object '$($Rule.Name)' has PolicyType User but no UserPolicy. Build one with New-SfosFirewallRuleUserPolicy."
            }
            $policyXml = ConvertTo-SfosFirewallRuleUserPolicyXml -UserPolicy $Rule.UserPolicy
        }
        'HTTPBased' {
            if (-not $Rule.HTTPBasedPolicy) {
                throw "The FirewallRule object '$($Rule.Name)' has PolicyType HTTPBased but no HTTPBasedPolicy. Build one with New-SfosFirewallRuleHTTPBasedPolicy."
            }
            $policyXml = ConvertTo-SfosFirewallRuleHTTPBasedPolicyXml -HTTPBasedPolicy $Rule.HTTPBasedPolicy
        }
        default {
            throw "The FirewallRule object '$($Rule.Name)' has PolicyType '$($Rule.PolicyType)'. Only Network, User and HTTPBased exist."
        }
    }

    return @"
<Set operation="$Operation">
  <FirewallRule>
    <Name>$nameEsc</Name>
    <Description>$descEsc</Description>
    <IPFamily>$ipFamilyEsc</IPFamily>
    <Status>$statusEsc</Status>
    <Position>$positionEsc</Position>
    $sectionXml
    <PolicyType>$policyTypeEsc</PolicyType>
    $afterBeforeXml
    $policyXml
  </FirewallRule>
</Set>
"@
}

<#
.SYNOPSIS
    Retrieves FirewallRule objects from the Sophos Firewall.

.DESCRIPTION
    Returns the firewall rules defined on the appliance, in evaluation order, with their
    top-level fields (Name, Description, IPFamily, Status, Position, Section, After, Before,
    PolicyType). Use this cmdlet to review the existing rulebase or to feed rules into another
    cmdlet through the pipeline. It only reads; nothing on the firewall changes. It needs an
    open connection from Connect-SfosFirewall, or the connection parameters supplied directly.
    You can combine several filters; the result always matches all of them.

.PARAMETER NameLike
    Optional. Returns only rules whose name contains the given text anywhere. This is a
    substring match, not a wildcard pattern. If omitted, the name is not used to filter.

.PARAMETER PolicyTypeLike
    Optional. Returns only rules whose PolicyType contains the given text anywhere, for
    example 'Network'. Applied on the client. If omitted, the PolicyType is not used to
    filter.

.PARAMETER Firewall
    Optional. Host name or IP address of the firewall. If omitted, the value from the current
    connection is used.

.PARAMETER Port
    Optional. TCP port of the management API, usually 4444. If omitted, the value from the
    current connection is used.

.PARAMETER Username
    Optional. User name for the API login. The account needs read permission for firewall
    rules. If omitted, the value from the current connection is used.

.PARAMETER Password
    Optional. Password for the API login, as a SecureString. If omitted, the value from the
    current connection is used.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the firewall certificate without validating it. Use this only for
    appliances that still present a self-signed certificate. If omitted, the certificate is
    validated.

.PARAMETER Session
    Optional. A session object from Connect-SfosFirewall, or the name of a session that was
    registered with Connect-SfosFirewall -Name. Use it to address a specific firewall when
    you work with more than one at a time. Any connection parameter you pass explicitly still
    takes precedence. If omitted, the stored default connection is used.

.PARAMETER AsXml
    Optional. Returns the raw XML elements sent by the firewall instead of PowerShell
    objects, for troubleshooting.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject. One object per firewall rule, with the
    properties Name, Description, IPFamily, Status, Position, Section, After, Before,
    PolicyType, NetworkPolicy, UserPolicy and HTTPBasedPolicy. Returns
    System.Xml.XmlElement when -AsXml is used, and an empty array when no rule matches.

.NOTES
    Only the policy property matching the rule's PolicyType is populated; the other two are
    $null. A NetworkPolicy and a UserPolicy carry the match and action fields, a UserPolicy
    additionally the identity fields; an HTTPBasedPolicy carries the web server publishing
    fields, including its site path routes and exceptions.

    Status is the rule's own Enable/Disable flag, not an indicator of API success or failure.

    The firewall itself evaluates at most one of several filters server-side; every filter
    passed here is re-applied on the client so the result matches all of them.

.EXAMPLE
    Get-SfosFirewallRule

    Lists every firewall rule on the firewall of the current connection.

.EXAMPLE
    Get-SfosFirewallRule -NameLike "Allow-LAN-to-WAN"

    Lists the rules whose name contains 'Allow-LAN-to-WAN'.

.EXAMPLE
    Get-SfosFirewallRule -PolicyTypeLike "Network" -AsXml

    Returns the raw XML of the Network-type rules, for example to check a field the standard
    output does not contain.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    New-SfosFirewallRule

.LINK
    Set-SfosFirewallRule
#>
function Get-SfosFirewallRule {
    [CmdletBinding()]
    param(
        # Functional parameters
        [string]$NameLike,
        [string]$PolicyTypeLike,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        # Output parameters
        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    # Server-side pre-filter. SFOS evaluates only the first <key> of the first <Filter>;
    # additional keys and blocks are silently dropped, so every requested filter is applied
    # again client-side below.
    $filterXml = ''
    if ($NameLike) {
        $nameLikeEsc = ConvertTo-SfosXmlEscaped -Text $NameLike
        $filterXml = ('<Filter><key name="Name" criteria="like">{0}</key></Filter>' -f $nameLikeEsc)
    }

    $inner = @"
<Get>
  <FirewallRule>
    $filterXml
  </FirewallRule>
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
        throw "Error retrieving FirewallRule objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content

    # Without this check a firewall-side error would be read as an empty result instead of
    # being reported. This also affects Set-SfosFirewallRule, which calls back into this
    # function to read the current object before every update.
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRule' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/FirewallRule[Name]' | ForEach-Object -Process {
        $_.Node
    }

    $ruleObjects = foreach ($node in @($nodes)) {
        $policyType = [string]$node.PolicyType

        $networkPolicy = $null
        $userPolicy = $null
        $httpBasedPolicy = $null

        if ($policyType -eq 'Network' -and $node.NetworkPolicy) {
            $networkPolicy = ConvertFrom-SfosFirewallRuleTrafficPolicyNode -PolicyNode $node.NetworkPolicy
        }
        elseif ($policyType -eq 'User' -and $node.UserPolicy) {
            $userPolicy = ConvertFrom-SfosFirewallRuleUserPolicyNode -PolicyNode $node.UserPolicy
        }
        elseif ($policyType -eq 'HTTPBased' -and $node.HTTPBasedPolicy) {
            $httpBasedPolicy = ConvertFrom-SfosFirewallRuleHTTPBasedPolicyNode -PolicyNode $node.HTTPBasedPolicy
        }

        [PSCustomObject]@{
            Name            = [string]$node.Name
            Description     = [string]$node.Description
            IPFamily        = [string]$node.IPFamily
            Status          = [string]$node.Status
            Position        = [string]$node.Position
            Section         = [string]$node.Section
            After           = [string]$node.After.Name
            Before          = [string]$node.Before.Name
            PolicyType      = $policyType
            NetworkPolicy   = $networkPolicy
            UserPolicy      = $userPolicy
            HTTPBasedPolicy = $httpBasedPolicy
        }
    }

    # Client-side filtering, combined with AND. Only the first <key> of the first <Filter> is
    # evaluated by SFOS, and unsupported keys are ignored altogether, so every filter is
    # re-applied here on the returned objects.
    $ruleObjects = @($ruleObjects)
    if ($NameLike) {
        $ruleObjects = @($ruleObjects | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }
    if ($PolicyTypeLike) {
        $ruleObjects = @($ruleObjects | Where-Object -FilterScript { $_.PolicyType -like "*$PolicyTypeLike*" })
    }

    if ($AsXml) {
        $keptNames = @($ruleObjects | ForEach-Object -Process { $_.Name })
        return @($nodes | Where-Object -FilterScript { $keptNames -contains $_.Name })
    }

    return $ruleObjects
}

<#
.SYNOPSIS
    Resolves one NetworkPolicy field value. Internal helper, not exported.

.DESCRIPTION
    Resolves the value of one NetworkPolicy field for New-SfosFirewallRuleNetworkPolicy and
    Set-SfosFirewallRule. An explicitly bound parameter always wins. Otherwise, when a base
    object is available, the base value is kept. Otherwise the parameter's own value is used
    unchanged.

.PARAMETER IsBound
    Whether the caller explicitly passed the parameter, from $PSBoundParameters.ContainsKey.

.PARAMETER Value
    The parameter's own value - the explicit value when IsBound is $true, otherwise its default.

.PARAMETER BaseValue
    The corresponding value from the base object (InputObject, or the NetworkPolicy being
    merged into).

.PARAMETER HasBase
    Whether a base object is available at all.
#>
function Resolve-SfosNetworkPolicyFieldValue {
    [CmdletBinding()]
    param(
        [bool]$IsBound,
        $Value,
        $BaseValue,
        [bool]$HasBase
    )

    if (-not $IsBound -and $HasBase) {
        return $BaseValue
    }
    return $Value
}

<#
.SYNOPSIS
    Builds a NetworkPolicy object for use with New-SfosFirewallRule or Set-SfosFirewallRule.

.DESCRIPTION
    Creates the object that New-SfosFirewallRule -NetworkPolicy and Set-SfosFirewallRule
    -NetworkPolicy expect. The cmdlet performs no API call; it only builds an in-memory
    object from named parameters, one per NetworkPolicy field. Pass an existing NetworkPolicy
    through -InputObject, for example the NetworkPolicy property returned by
    Get-SfosFirewallRule, to use it as a base and override only the fields you pass explicitly.

.PARAMETER InputObject
    Optional. An existing NetworkPolicy object to use as a base, for example the
    NetworkPolicy property returned by Get-SfosFirewallRule. Only parameters explicitly
    passed alongside -InputObject override the corresponding field; every other field is
    copied from -InputObject unchanged. Accepts pipeline input.

.PARAMETER Action
    Optional. Traffic handling action: Accept, Reject or Drop. Default: Accept.

.PARAMETER LogTraffic
    Optional. Whether to log traffic matching this rule: Enable or Disable. Default: Disable.

.PARAMETER SkipLocalDestined
    Optional. Skip this rule when the firewall itself is the destination: Enable or Disable.
    Default: Disable.

.PARAMETER SourceZone
    Optional. Source zone names, for example LAN, WAN, DMZ, VPN, Any. Zone names are
    firewall-defined, so no fixed list is enforced. If omitted, no source zone is set.

.PARAMETER SourceNetwork
    Optional. Source network or host object names. If omitted, no source network is set.

.PARAMETER DestinationZone
    Optional. Destination zone names, for example LAN, WAN, LOCAL, VPN, Any.

.PARAMETER Schedule
    Optional. Name of the schedule object this rule is active during. Default: All The Time.

.PARAMETER Service
    Optional. Service object names this rule matches, for example PING, SMTP. If omitted,
    the rule matches all services.

.PARAMETER DestinationNetwork
    Optional. Destination network or host object names.

.PARAMETER ExclusionSourceZone
    Optional. Source zone names the rule does not apply to. Traffic matching an exclusion is
    left to the rules below. If omitted, no source zone is excluded.

.PARAMETER ExclusionSourceNetwork
    Optional. Source network or host object names the rule does not apply to.

.PARAMETER ExclusionDestinationZone
    Optional. Destination zone names the rule does not apply to.

.PARAMETER ExclusionDestinationNetwork
    Optional. Destination network or host object names the rule does not apply to.

.PARAMETER ExclusionService
    Optional. Service object names the rule does not apply to.

.PARAMETER DSCPMarking
    Optional. QoS packet classification, -1 to 63. -1 means no DSCP marking. Default: -1.

.PARAMETER WebFilter
    Optional. Name of the web filter policy applied by this rule, or None. Default: None.

.PARAMETER WebCategoryBaseQoSPolicy
    Optional. Bandwidth limit toggle for web categories. Default: '' (empty).

.PARAMETER BlockQuickQuic
    Optional. Block the QUIC protocol: Enable or Disable. Default: Disable.

.PARAMETER ScanVirus
    Optional. Scan matching traffic for viruses: Enable or Disable. Default: Disable.

.PARAMETER ZeroDayProtection
    Optional. Enable zero-day threat protection: Enable or Disable. Default: Disable.

.PARAMETER ProxyMode
    Optional. Use the transparent web proxy: Enable or Disable. Default: Disable.

.PARAMETER DecryptHTTPS
    Optional. Decrypt HTTPS traffic for inspection: Enable or Disable. Default: Disable.

.PARAMETER ApplicationControl
    Optional. Name of the application control policy applied by this rule, or None.
    Default: None.

.PARAMETER ApplicationBaseQoSPolicy
    Optional. Bandwidth limit toggle for application categories. Default: '' (empty).

.PARAMETER IntrusionPrevention
    Optional. Name of the IPS policy applied by this rule, or None. Default: None.

.PARAMETER NDRActiveThreatIntelligence
    Optional. Enable active threat intelligence: Enable or Disable. Default: Disable.

.PARAMETER TrafficShappingPolicy
    Optional. Name of the traffic shaping policy applied by this rule, or None. The
    parameter name matches the wire element spelling used by the firewall. Default: None.

.PARAMETER ScanSMTP
    Optional. Scan SMTP traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanSMTPS
    Optional. Scan SMTPS traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanIMAP
    Optional. Scan IMAP traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanIMAPS
    Optional. Scan IMAPS traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanPOP3
    Optional. Scan POP3 traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanPOP3S
    Optional. Scan POP3S traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanFTP
    Optional. Scan FTP traffic: Enable or Disable. Default: Disable.

.PARAMETER SourceSecurityHeartbeat
    Optional. Require a source Security Heartbeat: Enable or Disable. Default: Disable.

.PARAMETER MinimumSourceHBPermitted
    Optional. Minimum source health status permitted: No Restriction, GREEN or YELLOW.
    Default: No Restriction.

.PARAMETER DestSecurityHeartbeat
    Optional. Require a destination Security Heartbeat: Enable or Disable. Default: Disable.

.PARAMETER MinimumDestinationHBPermitted
    Optional. Minimum destination health status permitted: No Restriction, GREEN or YELLOW.
    Default: No Restriction.

.INPUTS
    System.Management.Automation.PSCustomObject. A NetworkPolicy object, for example the
    NetworkPolicy property returned by Get-SfosFirewallRule, can be piped in as -InputObject.

.OUTPUTS
    System.Management.Automation.PSCustomObject. A NetworkPolicy object with the same
    property shape Get-SfosFirewallRule returns.

.NOTES
    Every field you do not pass, and that -InputObject does not supply, takes its own
    documented default rather than staying unset. Building the object without -InputObject
    and feeding it to Set-SfosFirewallRule therefore resets every field you did not name to
    that default on the existing rule; base the object on -InputObject with the
    NetworkPolicy property from Get-SfosFirewallRule when you only mean to change one field.

.EXAMPLE
    New-SfosFirewallRuleNetworkPolicy -SourceZone "LAN" -DestinationZone "WAN"

    Builds an Accept policy between LAN and WAN, with logging and scanning left at their
    defaults.

.EXAMPLE
    New-SfosFirewallRuleNetworkPolicy -SourceZone "LAN" -DestinationZone "DMZ" -Service "HTTPS" -LogTraffic Enable

    Builds an Accept policy for HTTPS traffic between LAN and DMZ, with traffic logging
    enabled.

.EXAMPLE
    (Get-SfosFirewallRule -NameLike "Allow-LAN-to-WAN").NetworkPolicy | New-SfosFirewallRuleNetworkPolicy -ScanVirus Enable

    Reads the policy of an existing rule and changes only ScanVirus, leaving every other
    field as read from the firewall.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    New-SfosFirewallRule

.LINK
    Set-SfosFirewallRule
#>
function New-SfosFirewallRuleNetworkPolicy {
    # PSUseShouldProcessForStateChangingFunctions is suppressed on purpose. This function
    # builds an in-memory object and never calls the API, so there is no state change for
    # ShouldProcess to confirm. The verb New is still correct - it creates an object that is
    # then handed to New-/Set-SfosFirewallRule, which do declare ShouldProcess.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)]
        [PSCustomObject]$InputObject,

        [ValidateSet('Accept', 'Reject', 'Drop')]
        [string]$Action = 'Accept',

        [ValidateSet('Enable', 'Disable')]
        [string]$LogTraffic = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$SkipLocalDestined = 'Disable',

        [string[]]$SourceZone,

        [string[]]$SourceNetwork,

        [string[]]$DestinationZone,

        [string]$Schedule = 'All The Time',

        [string[]]$Service,

        [string[]]$DestinationNetwork,

        [string[]]$ExclusionSourceZone,

        [string[]]$ExclusionSourceNetwork,

        [string[]]$ExclusionDestinationZone,

        [string[]]$ExclusionDestinationNetwork,

        [string[]]$ExclusionService,

        [ValidateRange(-1, 63)]
        [int]$DSCPMarking = -1,

        [string]$WebFilter = 'None',

        [string]$WebCategoryBaseQoSPolicy = '',

        [ValidateSet('Enable', 'Disable')]
        [string]$BlockQuickQuic = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanVirus = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ZeroDayProtection = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ProxyMode = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$DecryptHTTPS = 'Disable',

        [string]$ApplicationControl = 'None',

        [string]$ApplicationBaseQoSPolicy = '',

        [string]$IntrusionPrevention = 'None',

        [ValidateSet('Enable', 'Disable')]
        [string]$NDRActiveThreatIntelligence = 'Disable',

        [string]$TrafficShappingPolicy = 'None',

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanSMTP = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanSMTPS = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanIMAP = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanIMAPS = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanPOP3 = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanPOP3S = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanFTP = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$SourceSecurityHeartbeat = 'Disable',

        [ValidateSet('No Restriction', 'GREEN', 'YELLOW')]
        [string]$MinimumSourceHBPermitted = 'No Restriction',

        [ValidateSet('Enable', 'Disable')]
        [string]$DestSecurityHeartbeat = 'Disable',

        [ValidateSet('No Restriction', 'GREEN', 'YELLOW')]
        [string]$MinimumDestinationHBPermitted = 'No Restriction'
    )

    process {
        # $hasBase is $true only when -InputObject was actually supplied (and non-null) - a
        # $null InputObject falls through to the plain defaults, same as omitting the parameter.
        $hasBase = $PSBoundParameters.ContainsKey('InputObject') -and ($null -ne $InputObject)

        $resolvedAction = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('Action') -Value $Action -BaseValue $InputObject.Action -HasBase $hasBase
        $resolvedLogTraffic = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('LogTraffic') -Value $LogTraffic -BaseValue $InputObject.LogTraffic -HasBase $hasBase
        $resolvedSkipLocalDestined = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('SkipLocalDestined') -Value $SkipLocalDestined -BaseValue $InputObject.SkipLocalDestined -HasBase $hasBase
        $resolvedSourceZoneList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('SourceZone') -Value @($SourceZone) -BaseValue @($InputObject.SourceZoneList) -HasBase $hasBase
        $resolvedSourceNetworkList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('SourceNetwork') -Value @($SourceNetwork) -BaseValue @($InputObject.SourceNetworkList) -HasBase $hasBase
        $resolvedDestinationZoneList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('DestinationZone') -Value @($DestinationZone) -BaseValue @($InputObject.DestinationZoneList) -HasBase $hasBase
        $resolvedSchedule = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('Schedule') -Value $Schedule -BaseValue $InputObject.Schedule -HasBase $hasBase
        $resolvedServiceList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('Service') -Value @($Service) -BaseValue @($InputObject.ServiceList) -HasBase $hasBase
        $resolvedDestinationNetworkList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('DestinationNetwork') -Value @($DestinationNetwork) -BaseValue @($InputObject.DestinationNetworkList) -HasBase $hasBase
        $resolvedExclusionSourceZoneList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ExclusionSourceZone') -Value @($ExclusionSourceZone) -BaseValue @($InputObject.ExclusionSourceZoneList) -HasBase $hasBase
        $resolvedExclusionSourceNetworkList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ExclusionSourceNetwork') -Value @($ExclusionSourceNetwork) -BaseValue @($InputObject.ExclusionSourceNetworkList) -HasBase $hasBase
        $resolvedExclusionDestinationZoneList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ExclusionDestinationZone') -Value @($ExclusionDestinationZone) -BaseValue @($InputObject.ExclusionDestinationZoneList) -HasBase $hasBase
        $resolvedExclusionDestinationNetworkList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ExclusionDestinationNetwork') -Value @($ExclusionDestinationNetwork) -BaseValue @($InputObject.ExclusionDestinationNetworkList) -HasBase $hasBase
        $resolvedExclusionServiceList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ExclusionService') -Value @($ExclusionService) -BaseValue @($InputObject.ExclusionServiceList) -HasBase $hasBase
        $resolvedDSCPMarking = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('DSCPMarking') -Value ([string]$DSCPMarking) -BaseValue $InputObject.DSCPMarking -HasBase $hasBase
        $resolvedWebFilter = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('WebFilter') -Value $WebFilter -BaseValue $InputObject.WebFilter -HasBase $hasBase
        $resolvedWebCategoryBaseQoSPolicy = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('WebCategoryBaseQoSPolicy') -Value $WebCategoryBaseQoSPolicy -BaseValue $InputObject.WebCategoryBaseQoSPolicy -HasBase $hasBase
        $resolvedBlockQuickQuic = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('BlockQuickQuic') -Value $BlockQuickQuic -BaseValue $InputObject.BlockQuickQuic -HasBase $hasBase
        $resolvedScanVirus = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ScanVirus') -Value $ScanVirus -BaseValue $InputObject.ScanVirus -HasBase $hasBase
        $resolvedZeroDayProtection = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ZeroDayProtection') -Value $ZeroDayProtection -BaseValue $InputObject.ZeroDayProtection -HasBase $hasBase
        $resolvedProxyMode = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ProxyMode') -Value $ProxyMode -BaseValue $InputObject.ProxyMode -HasBase $hasBase
        $resolvedDecryptHTTPS = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('DecryptHTTPS') -Value $DecryptHTTPS -BaseValue $InputObject.DecryptHTTPS -HasBase $hasBase
        $resolvedApplicationControl = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ApplicationControl') -Value $ApplicationControl -BaseValue $InputObject.ApplicationControl -HasBase $hasBase
        $resolvedApplicationBaseQoSPolicy = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ApplicationBaseQoSPolicy') -Value $ApplicationBaseQoSPolicy -BaseValue $InputObject.ApplicationBaseQoSPolicy -HasBase $hasBase
        $resolvedIntrusionPrevention = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('IntrusionPrevention') -Value $IntrusionPrevention -BaseValue $InputObject.IntrusionPrevention -HasBase $hasBase
        $resolvedNDRActiveThreatIntelligence = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('NDRActiveThreatIntelligence') -Value $NDRActiveThreatIntelligence -BaseValue $InputObject.NDRActiveThreatIntelligence -HasBase $hasBase
        $resolvedTrafficShappingPolicy = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('TrafficShappingPolicy') -Value $TrafficShappingPolicy -BaseValue $InputObject.TrafficShappingPolicy -HasBase $hasBase
        $resolvedScanSMTP = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ScanSMTP') -Value $ScanSMTP -BaseValue $InputObject.ScanSMTP -HasBase $hasBase
        $resolvedScanSMTPS = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ScanSMTPS') -Value $ScanSMTPS -BaseValue $InputObject.ScanSMTPS -HasBase $hasBase
        $resolvedScanIMAP = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ScanIMAP') -Value $ScanIMAP -BaseValue $InputObject.ScanIMAP -HasBase $hasBase
        $resolvedScanIMAPS = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ScanIMAPS') -Value $ScanIMAPS -BaseValue $InputObject.ScanIMAPS -HasBase $hasBase
        $resolvedScanPOP3 = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ScanPOP3') -Value $ScanPOP3 -BaseValue $InputObject.ScanPOP3 -HasBase $hasBase
        $resolvedScanPOP3S = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ScanPOP3S') -Value $ScanPOP3S -BaseValue $InputObject.ScanPOP3S -HasBase $hasBase
        $resolvedScanFTP = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ScanFTP') -Value $ScanFTP -BaseValue $InputObject.ScanFTP -HasBase $hasBase
        $resolvedSourceSecurityHeartbeat = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('SourceSecurityHeartbeat') -Value $SourceSecurityHeartbeat -BaseValue $InputObject.SourceSecurityHeartbeat -HasBase $hasBase
        $resolvedMinimumSourceHBPermitted = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('MinimumSourceHBPermitted') -Value $MinimumSourceHBPermitted -BaseValue $InputObject.MinimumSourceHBPermitted -HasBase $hasBase
        $resolvedDestSecurityHeartbeat = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('DestSecurityHeartbeat') -Value $DestSecurityHeartbeat -BaseValue $InputObject.DestSecurityHeartbeat -HasBase $hasBase
        $resolvedMinimumDestinationHBPermitted = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('MinimumDestinationHBPermitted') -Value $MinimumDestinationHBPermitted -BaseValue $InputObject.MinimumDestinationHBPermitted -HasBase $hasBase

        return [PSCustomObject]@{
            Action                        = $resolvedAction
            LogTraffic                    = $resolvedLogTraffic
            SkipLocalDestined             = $resolvedSkipLocalDestined
            SourceZoneList                = $resolvedSourceZoneList
            SourceNetworkList             = $resolvedSourceNetworkList
            DestinationZoneList           = $resolvedDestinationZoneList
            Schedule                      = $resolvedSchedule
            ServiceList                   = $resolvedServiceList
            DestinationNetworkList        = $resolvedDestinationNetworkList
            ExclusionSourceZoneList         = $resolvedExclusionSourceZoneList
            ExclusionSourceNetworkList      = $resolvedExclusionSourceNetworkList
            ExclusionDestinationZoneList    = $resolvedExclusionDestinationZoneList
            ExclusionDestinationNetworkList = $resolvedExclusionDestinationNetworkList
            ExclusionServiceList            = $resolvedExclusionServiceList
            DSCPMarking                   = [string]$resolvedDSCPMarking
            WebFilter                     = $resolvedWebFilter
            WebCategoryBaseQoSPolicy      = $resolvedWebCategoryBaseQoSPolicy
            BlockQuickQuic                = $resolvedBlockQuickQuic
            ScanVirus                     = $resolvedScanVirus
            ZeroDayProtection             = $resolvedZeroDayProtection
            ProxyMode                     = $resolvedProxyMode
            DecryptHTTPS                  = $resolvedDecryptHTTPS
            ApplicationControl            = $resolvedApplicationControl
            ApplicationBaseQoSPolicy      = $resolvedApplicationBaseQoSPolicy
            IntrusionPrevention           = $resolvedIntrusionPrevention
            NDRActiveThreatIntelligence   = $resolvedNDRActiveThreatIntelligence
            TrafficShappingPolicy         = $resolvedTrafficShappingPolicy
            ScanSMTP                      = $resolvedScanSMTP
            ScanSMTPS                     = $resolvedScanSMTPS
            ScanIMAP                      = $resolvedScanIMAP
            ScanIMAPS                     = $resolvedScanIMAPS
            ScanPOP3                      = $resolvedScanPOP3
            ScanPOP3S                     = $resolvedScanPOP3S
            ScanFTP                       = $resolvedScanFTP
            SourceSecurityHeartbeat       = $resolvedSourceSecurityHeartbeat
            MinimumSourceHBPermitted      = $resolvedMinimumSourceHBPermitted
            DestSecurityHeartbeat         = $resolvedDestSecurityHeartbeat
            MinimumDestinationHBPermitted = $resolvedMinimumDestinationHBPermitted
        }
    }
}

<#
.SYNOPSIS
    Builds a UserPolicy object for use with New-SfosFirewallRule or Set-SfosFirewallRule.

.DESCRIPTION
    Creates the object that New-SfosFirewallRule -UserPolicy and Set-SfosFirewallRule
    -UserPolicy expect. A user rule matches traffic on the identity of the signed-in user or
    group in addition to the network criteria, so this object carries every NetworkPolicy field
    plus the identity fields. The cmdlet performs no API call; it only builds an in-memory
    object from named parameters. Pass an existing UserPolicy through -InputObject, for example
    the UserPolicy property returned by Get-SfosFirewallRule, to use it as a base and override
    only the fields you pass explicitly.

.PARAMETER InputObject
    Optional. An existing UserPolicy object to use as a base, for example the UserPolicy
    property returned by Get-SfosFirewallRule. Only parameters explicitly passed alongside
    -InputObject override the corresponding field; every other field is copied from
    -InputObject unchanged. Accepts pipeline input.

.PARAMETER MatchIdentity
    Optional. Whether the rule matches on user identity: Enable or Disable. Default: Enable.
    A user rule sent with Disable is stored by the firewall as a Network rule, and the API
    still answers with success, so leave this at Enable for a rule that is meant to stay a
    user rule.

.PARAMETER ShowCaptivePortal
    Optional. Whether traffic from unknown users is accepted and redirected to the captive
    portal: Enable or Disable. Default: Disable.

.PARAMETER Identity
    Optional. Names of the users or user groups the rule applies to. If omitted, the rule
    applies to every identity.

.PARAMETER DataAccounting
    Optional. Whether the traffic of this rule counts towards the user's data accounting:
    Enable or Disable. Default: Enable.

.PARAMETER WebFilterInternetScheme
    Optional. Whether the user-based web filter policy is applied: Enable or Disable.
    Default: Disable.

.PARAMETER ApplicationControlInternetScheme
    Optional. Whether the user-based application filter policy is applied: Enable or Disable.
    Default: Disable.

.PARAMETER Action
    Optional. Traffic handling action: Accept, Reject or Drop. Default: Accept.

.PARAMETER LogTraffic
    Optional. Whether to log traffic matching this rule: Enable or Disable. Default: Disable.

.PARAMETER SkipLocalDestined
    Optional. Skip this rule when the firewall itself is the destination: Enable or Disable.
    Default: Disable.

.PARAMETER SourceZone
    Optional. Source zone names, for example LAN, WAN, DMZ, VPN, Any.

.PARAMETER SourceNetwork
    Optional. Source network or host object names.

.PARAMETER DestinationZone
    Optional. Destination zone names, for example LAN, WAN, LOCAL, VPN, Any.

.PARAMETER Schedule
    Optional. Name of the schedule object this rule is active during. Default: All The Time.

.PARAMETER Service
    Optional. Service object names this rule matches. If omitted, the rule matches all
    services.

.PARAMETER DestinationNetwork
    Optional. Destination network or host object names.

.PARAMETER ExclusionSourceZone
    Optional. Source zone names the rule does not apply to.

.PARAMETER ExclusionSourceNetwork
    Optional. Source network or host object names the rule does not apply to.

.PARAMETER ExclusionDestinationZone
    Optional. Destination zone names the rule does not apply to.

.PARAMETER ExclusionDestinationNetwork
    Optional. Destination network or host object names the rule does not apply to.

.PARAMETER ExclusionService
    Optional. Service object names the rule does not apply to.

.PARAMETER DSCPMarking
    Optional. QoS packet classification, -1 to 63. -1 means no DSCP marking. Default: -1.

.PARAMETER WebFilter
    Optional. Name of the web filter policy applied by this rule, or None. Default: None.

.PARAMETER WebCategoryBaseQoSPolicy
    Optional. Bandwidth limit toggle for web categories. Default: '' (empty).

.PARAMETER BlockQuickQuic
    Optional. Block the QUIC protocol: Enable or Disable. Default: Disable.

.PARAMETER ScanVirus
    Optional. Scan matching traffic for viruses: Enable or Disable. Default: Disable.

.PARAMETER ZeroDayProtection
    Optional. Enable zero-day threat protection: Enable or Disable. Default: Disable.

.PARAMETER ProxyMode
    Optional. Use the transparent web proxy: Enable or Disable. Default: Disable.

.PARAMETER DecryptHTTPS
    Optional. Decrypt HTTPS traffic for inspection: Enable or Disable. Default: Disable.

.PARAMETER ApplicationControl
    Optional. Name of the application control policy applied by this rule, or None.
    Default: None.

.PARAMETER ApplicationBaseQoSPolicy
    Optional. Bandwidth limit toggle for application categories. Default: '' (empty).

.PARAMETER IntrusionPrevention
    Optional. Name of the IPS policy applied by this rule, or None. Default: None.

.PARAMETER NDRActiveThreatIntelligence
    Optional. Enable active threat intelligence: Enable or Disable. Default: Disable.

.PARAMETER TrafficShappingPolicy
    Optional. Name of the traffic shaping policy applied by this rule, or None. The parameter
    name matches the wire element spelling used by the firewall. Default: None.

.PARAMETER ScanSMTP
    Optional. Scan SMTP traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanSMTPS
    Optional. Scan SMTPS traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanIMAP
    Optional. Scan IMAP traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanIMAPS
    Optional. Scan IMAPS traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanPOP3
    Optional. Scan POP3 traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanPOP3S
    Optional. Scan POP3S traffic: Enable or Disable. Default: Disable.

.PARAMETER ScanFTP
    Optional. Scan FTP traffic: Enable or Disable. Default: Disable.

.PARAMETER SourceSecurityHeartbeat
    Optional. Require a source Security Heartbeat: Enable or Disable. Default: Disable.

.PARAMETER MinimumSourceHBPermitted
    Optional. Minimum source health status permitted: No Restriction, GREEN or YELLOW.
    Default: No Restriction.

.PARAMETER DestSecurityHeartbeat
    Optional. Require a destination Security Heartbeat: Enable or Disable. Default: Disable.

.PARAMETER MinimumDestinationHBPermitted
    Optional. Minimum destination health status permitted: No Restriction, GREEN or YELLOW.
    Default: No Restriction.

.INPUTS
    System.Management.Automation.PSCustomObject. A UserPolicy object, for example the
    UserPolicy property returned by Get-SfosFirewallRule, can be piped in as -InputObject.

.OUTPUTS
    System.Management.Automation.PSCustomObject. A UserPolicy object with the same property
    shape Get-SfosFirewallRule returns.

.NOTES
    Every field you do not pass, and that -InputObject does not supply, takes its own
    documented default rather than staying unset. Building the object without -InputObject and
    feeding it to Set-SfosFirewallRule therefore resets every field you did not name to that
    default on the existing rule; base the object on -InputObject with the UserPolicy property
    from Get-SfosFirewallRule when you only mean to change one field.

.EXAMPLE
    New-SfosFirewallRuleUserPolicy -SourceZone "LAN" -DestinationZone "WAN" -Identity "Guest Group"

    Builds an Accept policy for the members of the group 'Guest Group' from LAN to WAN.

.EXAMPLE
    (Get-SfosFirewallRule -NameLike "Staff-Internet").UserPolicy | New-SfosFirewallRuleUserPolicy -LogTraffic Enable

    Reads the policy of an existing user rule and changes only LogTraffic, leaving every other
    field as read from the firewall.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    New-SfosFirewallRule

.LINK
    Set-SfosFirewallRule
#>
function New-SfosFirewallRuleUserPolicy {
    # PSUseShouldProcessForStateChangingFunctions is suppressed on purpose. This function
    # builds an in-memory object and never calls the API, so there is no state change for
    # ShouldProcess to confirm.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)]
        [PSCustomObject]$InputObject,

        [ValidateSet('Enable', 'Disable')]
        [string]$MatchIdentity = 'Enable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ShowCaptivePortal = 'Disable',

        [string[]]$Identity,

        [ValidateSet('Enable', 'Disable')]
        [string]$DataAccounting = 'Enable',

        [ValidateSet('Enable', 'Disable')]
        [string]$WebFilterInternetScheme = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$ApplicationControlInternetScheme = 'Disable',

        # The fields below are the ones a UserPolicy shares with a NetworkPolicy. They carry no
        # defaults here: only the ones the caller actually bound are forwarded to
        # New-SfosFirewallRuleNetworkPolicy, which owns the default of every shared field. A
        # second set of defaults here would silently drift from that one.
        [ValidateSet('Accept', 'Reject', 'Drop')]
        [string]$Action,

        [ValidateSet('Enable', 'Disable')]
        [string]$LogTraffic,

        [ValidateSet('Enable', 'Disable')]
        [string]$SkipLocalDestined,

        [string[]]$SourceZone,

        [string[]]$SourceNetwork,

        [string[]]$DestinationZone,

        [string]$Schedule,

        [string[]]$Service,

        [string[]]$DestinationNetwork,

        [string[]]$ExclusionSourceZone,

        [string[]]$ExclusionSourceNetwork,

        [string[]]$ExclusionDestinationZone,

        [string[]]$ExclusionDestinationNetwork,

        [string[]]$ExclusionService,

        [ValidateRange(-1, 63)]
        [int]$DSCPMarking,

        [string]$WebFilter,

        [string]$WebCategoryBaseQoSPolicy,

        [ValidateSet('Enable', 'Disable')]
        [string]$BlockQuickQuic,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanVirus,

        [ValidateSet('Enable', 'Disable')]
        [string]$ZeroDayProtection,

        [ValidateSet('Enable', 'Disable')]
        [string]$ProxyMode,

        [ValidateSet('Enable', 'Disable')]
        [string]$DecryptHTTPS,

        [string]$ApplicationControl,

        [string]$ApplicationBaseQoSPolicy,

        [string]$IntrusionPrevention,

        [ValidateSet('Enable', 'Disable')]
        [string]$NDRActiveThreatIntelligence,

        [string]$TrafficShappingPolicy,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanSMTP,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanSMTPS,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanIMAP,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanIMAPS,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanPOP3,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanPOP3S,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanFTP,

        [ValidateSet('Enable', 'Disable')]
        [string]$SourceSecurityHeartbeat,

        [ValidateSet('No Restriction', 'GREEN', 'YELLOW')]
        [string]$MinimumSourceHBPermitted,

        [ValidateSet('Enable', 'Disable')]
        [string]$DestSecurityHeartbeat,

        [ValidateSet('No Restriction', 'GREEN', 'YELLOW')]
        [string]$MinimumDestinationHBPermitted
    )

    begin {
        $sharedFieldNames = @(
            'Action', 'LogTraffic', 'SkipLocalDestined', 'SourceZone', 'SourceNetwork',
            'DestinationZone', 'Schedule', 'Service', 'DestinationNetwork',
            'ExclusionSourceZone', 'ExclusionSourceNetwork', 'ExclusionDestinationZone',
            'ExclusionDestinationNetwork', 'ExclusionService', 'DSCPMarking', 'WebFilter',
            'WebCategoryBaseQoSPolicy', 'BlockQuickQuic', 'ScanVirus', 'ZeroDayProtection',
            'ProxyMode', 'DecryptHTTPS', 'ApplicationControl', 'ApplicationBaseQoSPolicy',
            'IntrusionPrevention', 'NDRActiveThreatIntelligence', 'TrafficShappingPolicy',
            'ScanSMTP', 'ScanSMTPS', 'ScanIMAP', 'ScanIMAPS', 'ScanPOP3', 'ScanPOP3S',
            'ScanFTP', 'SourceSecurityHeartbeat', 'MinimumSourceHBPermitted',
            'DestSecurityHeartbeat', 'MinimumDestinationHBPermitted'
        )
    }

    process {
        $hasBase = $PSBoundParameters.ContainsKey('InputObject') -and ($null -ne $InputObject)

        $sharedArguments = @{}
        foreach ($fieldName in $sharedFieldNames) {
            if ($PSBoundParameters.ContainsKey($fieldName)) {
                $sharedArguments[$fieldName] = $PSBoundParameters[$fieldName]
            }
        }
        if ($hasBase) {
            $sharedArguments['InputObject'] = $InputObject
        }

        $policy = New-SfosFirewallRuleNetworkPolicy @sharedArguments

        $resolvedMatchIdentity = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('MatchIdentity') -Value $MatchIdentity -BaseValue $InputObject.MatchIdentity -HasBase $hasBase
        $resolvedShowCaptivePortal = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ShowCaptivePortal') -Value $ShowCaptivePortal -BaseValue $InputObject.ShowCaptivePortal -HasBase $hasBase
        $resolvedDataAccounting = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('DataAccounting') -Value $DataAccounting -BaseValue $InputObject.DataAccounting -HasBase $hasBase
        $resolvedWebFilterInternetScheme = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('WebFilterInternetScheme') -Value $WebFilterInternetScheme -BaseValue $InputObject.WebFilterInternetScheme -HasBase $hasBase
        $resolvedApplicationControlInternetScheme = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ApplicationControlInternetScheme') -Value $ApplicationControlInternetScheme -BaseValue $InputObject.ApplicationControlInternetScheme -HasBase $hasBase
        $resolvedIdentityList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('Identity') -Value @($Identity) -BaseValue @($InputObject.IdentityList) -HasBase $hasBase

        Add-Member -InputObject $policy -MemberType NoteProperty -Name 'MatchIdentity' -Value $resolvedMatchIdentity
        Add-Member -InputObject $policy -MemberType NoteProperty -Name 'ShowCaptivePortal' -Value $resolvedShowCaptivePortal
        Add-Member -InputObject $policy -MemberType NoteProperty -Name 'DataAccounting' -Value $resolvedDataAccounting
        Add-Member -InputObject $policy -MemberType NoteProperty -Name 'WebFilterInternetScheme' -Value $resolvedWebFilterInternetScheme
        Add-Member -InputObject $policy -MemberType NoteProperty -Name 'ApplicationControlInternetScheme' -Value $resolvedApplicationControlInternetScheme
        Add-Member -InputObject $policy -MemberType NoteProperty -Name 'IdentityList' -Value ([string[]]@($resolvedIdentityList))

        return $policy
    }
}

<#
.SYNOPSIS
    Normalises one site path route of an HTTPBasedPolicy. Internal helper, not exported.

.DESCRIPTION
    Accepts a hashtable or an object describing one site path route and returns it with every
    property the XML writer needs, filling the appliance's own defaults for the properties the
    caller left out.

.PARAMETER AccessPath
    Hashtable or object with at least Path and Backend.
#>
function ConvertTo-SfosFirewallRuleAccessPathObject {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [object]$AccessPath
    )

    $source = $AccessPath
    if ($AccessPath -is [hashtable]) {
        $source = [PSCustomObject]$AccessPath
    }

    $path = @($source.Path | Where-Object -FilterScript { $_ })
    if ($path.Count -eq 0) {
        throw "An access path of an HTTPBasedPolicy needs a Path, for example '/'."
    }

    $backend = @($source.Backend | Where-Object -FilterScript { $_ })
    if ($backend.Count -eq 0) {
        throw "The access path '$($path[0])' of an HTTPBasedPolicy needs at least one Backend - the name of a web server created with New-SfosWebServer."
    }

    return [PSCustomObject]@{
        Path                  = [string[]]$path
        Backend               = [string[]]$backend
        BackendPath           = [string]$source.BackendPath
        AuthenticationProfile = [string]$source.AuthenticationProfile
        AllowedNetworkList    = [string[]]@($source.AllowedNetworkList | Where-Object -FilterScript { $_ })
        DeniedNetworkList     = [string[]]@($source.DeniedNetworkList | Where-Object -FilterScript { $_ })
        BlockedCountryList    = [string[]]@($source.BlockedCountryList | Where-Object -FilterScript { $_ })
        BlockUnknownCountry   = if ($null -ne $source.BlockUnknownCountry) { [string]$source.BlockUnknownCountry } else { '0' }
        StickySessionStatus   = if ($null -ne $source.StickySessionStatus) { [string]$source.StickySessionStatus } else { '0' }
        HotStandby            = if ($null -ne $source.HotStandby) { [string]$source.HotStandby } else { '0' }
        WebsocketPassthrough  = if ($null -ne $source.WebsocketPassthrough) { [string]$source.WebsocketPassthrough } else { '0' }
    }
}

<#
.SYNOPSIS
    Normalises one exception of an HTTPBasedPolicy. Internal helper, not exported.

.DESCRIPTION
    Accepts a hashtable or an object describing one web application firewall exception and
    returns it with every property the XML writer needs, filling the appliance's own defaults
    for the properties the caller left out.

.PARAMETER Exception
    Hashtable or object with at least PathList or SourceList.
#>
function ConvertTo-SfosFirewallRuleExceptionObject {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [object]$Exception
    )

    $source = $Exception
    if ($Exception -is [hashtable]) {
        $source = [PSCustomObject]$Exception
    }

    $pathList = [string[]]@($source.PathList | Where-Object -FilterScript { $_ })
    $sourceList = [string[]]@($source.SourceList | Where-Object -FilterScript { $_ })
    if ($pathList.Count -eq 0 -and $sourceList.Count -eq 0) {
        throw 'An exception of an HTTPBasedPolicy needs at least one PathList or SourceList entry.'
    }

    $operator = 'and'
    if ($source.Operator) {
        $operator = [string]$source.Operator
    }

    return [PSCustomObject]@{
        PathList                     = $pathList
        SourceList                   = $sourceList
        Operator                     = $operator
        SkipThreatFilterCategoryList = [string[]]@($source.SkipThreatFilterCategoryList | Where-Object -FilterScript { $_ })
        SkipAntiVirus                = if ($null -ne $source.SkipAntiVirus) { [string]$source.SkipAntiVirus } else { '0' }
        SkipBadClients               = if ($null -ne $source.SkipBadClients) { [string]$source.SkipBadClients } else { '0' }
        SkipCookieSigning            = if ($null -ne $source.SkipCookieSigning) { [string]$source.SkipCookieSigning } else { '0' }
        SkipFormHardening            = if ($null -ne $source.SkipFormHardening) { [string]$source.SkipFormHardening } else { '0' }
        SkipUrlHardening             = if ($null -ne $source.SkipUrlHardening) { [string]$source.SkipUrlHardening } else { '0' }
        SkipHtmlRewrite              = if ($null -ne $source.SkipHtmlRewrite) { [string]$source.SkipHtmlRewrite } else { '0' }
        SkipFormMissingToken         = if ($null -ne $source.SkipFormMissingToken) { [string]$source.SkipFormMissingToken } else { '0' }
    }
}

<#
.SYNOPSIS
    Builds an HTTPBasedPolicy object for use with New-SfosFirewallRule or Set-SfosFirewallRule.

.DESCRIPTION
    Creates the object that New-SfosFirewallRule -HTTPBasedPolicy and Set-SfosFirewallRule
    -HTTPBasedPolicy expect. An HTTP-based rule publishes an internal web server through the
    firewall's web application firewall: the firewall listens on the given address and port and
    forwards matching requests to the web servers named in the site path routes. The cmdlet
    performs no API call; it only builds an in-memory object. Pass an existing HTTPBasedPolicy
    through -InputObject, for example the HTTPBasedPolicy property returned by
    Get-SfosFirewallRule, to use it as a base and override only the fields you pass explicitly.

    The web servers referenced by -AccessPath have to exist before the rule is written; create
    them with New-SfosWebServer from the SophosFirewall.WebServer module.

.PARAMETER InputObject
    Optional. An existing HTTPBasedPolicy object to use as a base, for example the
    HTTPBasedPolicy property returned by Get-SfosFirewallRule. Only parameters explicitly
    passed alongside -InputObject override the corresponding field. Accepts pipeline input.

.PARAMETER HostedAddress
    Required unless -InputObject supplies it. The address the firewall listens on, written as
    the interface host the appliance keeps for that interface: a hash sign followed by the
    interface name, for example '#Port2'. An interface name without the hash sign, an IP host
    object or a plain IP address is refused by the firewall.

.PARAMETER ListenPort
    Required unless -InputObject supplies it. TCP port the firewall listens on, 1 to 65535.
    Ports already used by the appliance itself, such as the web admin port, are refused.

.PARAMETER Domain
    Required unless -InputObject supplies it. Fully qualified domain names the published web
    server answers for.

.PARAMETER AccessPath
    Required unless -InputObject supplies it. One or more site path routes, each a hashtable or
    object with Path (for example '/'), Backend (names of web server objects) and optionally
    BackendPath, AuthenticationProfile, AllowedNetworkList, DeniedNetworkList,
    BlockedCountryList, BlockUnknownCountry, StickySessionStatus, HotStandby and
    WebsocketPassthrough. The boolean fields use the appliance's own spelling, 1 and 0.

.PARAMETER Exception
    Optional. Web application firewall exceptions, each a hashtable or object with PathList
    and/or SourceList, Operator (and/or) and the Skip fields. If omitted, the rule has no
    exceptions.

.PARAMETER HTTPS
    Optional. Whether the firewall listens with TLS: Enable or Disable. Default: Disable.
    With Enable, -Certificate names the certificate to present.

.PARAMETER Certificate
    Optional. Name of the certificate presented when -HTTPS is Enable. Default: '' (empty).

.PARAMETER RedirectHTTP
    Optional. Redirect plain HTTP requests to the HTTPS listener: Enable or Disable.
    Default: Disable.

.PARAMETER ProtocolSecurity
    Optional. Name of the web server protection policy applied to the traffic.
    Default: '' (empty).

.PARAMETER CompressionSupport
    Optional. Pass compressed content through to the client: Enable or Disable.
    Default: Disable.

.PARAMETER RewriteHTML
    Optional. Rewrite links in returned pages so they stay valid: Enable or 0. The firewall
    spells the off state of this one field as 0, not Disable. Default: 0.

.PARAMETER RewriteCookies
    Optional. Rewrite cookies of returned pages: Enable or Disable. Default: Disable.

.PARAMETER PassHostHeader
    Optional. Forward the client's Host header to the web server: Enable or Disable.
    Default: Disable.

.PARAMETER IntrusionPrevention
    Optional. Name of the IPS policy applied by this rule, or None. Default: None.

.PARAMETER NDRActiveThreatIntelligence
    Optional. Enable active threat intelligence: Enable or Disable. Default: Disable.

.PARAMETER TrafficShapingPolicy
    Optional. Name of the traffic shaping policy applied by this rule, or None. Spelled
    correctly here, unlike the same field of a NetworkPolicy. Default: None.

.PARAMETER ResponseFieldSize
    Optional. Maximum size in bytes of a single response header field. Default: 8192.

.INPUTS
    System.Management.Automation.PSCustomObject. An HTTPBasedPolicy object, for example the
    HTTPBasedPolicy property returned by Get-SfosFirewallRule, can be piped in as
    -InputObject.

.OUTPUTS
    System.Management.Automation.PSCustomObject. An HTTPBasedPolicy object with the same
    property shape Get-SfosFirewallRule returns.

.NOTES
    InterfaceUnavailable and BackendsUnavailable appear on the object Get-SfosFirewallRule
    returns but cannot be set: the appliance reports them and ignores them on a write.

.EXAMPLE
    $path = @{ Path = '/'; Backend = 'Intranet-Server' }
    New-SfosFirewallRuleHTTPBasedPolicy -HostedAddress '#Port2' -ListenPort 443 -HTTPS Enable -Certificate 'ApplianceCertificate' -Domain 'intranet.example.com' -AccessPath $path

    Builds a policy that publishes the web server object 'Intranet-Server' over TLS on the
    interface host #Port2.

.EXAMPLE
    (Get-SfosFirewallRule -NameLike "Publish-Intranet").HTTPBasedPolicy | New-SfosFirewallRuleHTTPBasedPolicy -PassHostHeader Enable

    Reads the policy of an existing HTTP-based rule and changes only PassHostHeader, leaving
    the site path routes and exceptions as read from the firewall.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    New-SfosFirewallRule

.LINK
    Set-SfosFirewallRule
#>
function New-SfosFirewallRuleHTTPBasedPolicy {
    # PSUseShouldProcessForStateChangingFunctions is suppressed on purpose. This function
    # builds an in-memory object and never calls the API, so there is no state change for
    # ShouldProcess to confirm.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)]
        [PSCustomObject]$InputObject,

        [string]$HostedAddress,

        [ValidateRange(1, 65535)]
        [int]$ListenPort,

        [string[]]$Domain,

        [object[]]$AccessPath,

        [object[]]$Exception,

        [ValidateSet('Enable', 'Disable')]
        [string]$HTTPS = 'Disable',

        [string]$Certificate = '',

        [ValidateSet('Enable', 'Disable')]
        [string]$RedirectHTTP = 'Disable',

        [string]$ProtocolSecurity = '',

        [ValidateSet('Enable', 'Disable')]
        [string]$CompressionSupport = 'Disable',

        [ValidateSet('Enable', '0')]
        [string]$RewriteHTML = '0',

        [ValidateSet('Enable', 'Disable')]
        [string]$RewriteCookies = 'Disable',

        [ValidateSet('Enable', 'Disable')]
        [string]$PassHostHeader = 'Disable',

        [string]$IntrusionPrevention = 'None',

        [ValidateSet('Enable', 'Disable')]
        [string]$NDRActiveThreatIntelligence = 'Disable',

        [string]$TrafficShapingPolicy = 'None',

        [int]$ResponseFieldSize = 8192
    )

    process {
        $hasBase = $PSBoundParameters.ContainsKey('InputObject') -and ($null -ne $InputObject)

        $resolvedHostedAddress = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('HostedAddress') -Value $HostedAddress -BaseValue $InputObject.HostedAddress -HasBase $hasBase
        $resolvedListenPort = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ListenPort') -Value ([string]$ListenPort) -BaseValue $InputObject.ListenPort -HasBase $hasBase
        $resolvedDomainList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('Domain') -Value @($Domain) -BaseValue @($InputObject.DomainList) -HasBase $hasBase
        $resolvedAccessPathList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('AccessPath') -Value @($AccessPath) -BaseValue @($InputObject.AccessPathList) -HasBase $hasBase
        $resolvedExceptionList = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('Exception') -Value @($Exception) -BaseValue @($InputObject.ExceptionList) -HasBase $hasBase
        $resolvedHTTPS = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('HTTPS') -Value $HTTPS -BaseValue $InputObject.HTTPS -HasBase $hasBase
        $resolvedCertificate = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('Certificate') -Value $Certificate -BaseValue $InputObject.Certificate -HasBase $hasBase
        $resolvedRedirectHTTP = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('RedirectHTTP') -Value $RedirectHTTP -BaseValue $InputObject.RedirectHTTP -HasBase $hasBase
        $resolvedProtocolSecurity = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ProtocolSecurity') -Value $ProtocolSecurity -BaseValue $InputObject.ProtocolSecurity -HasBase $hasBase
        $resolvedCompressionSupport = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('CompressionSupport') -Value $CompressionSupport -BaseValue $InputObject.CompressionSupport -HasBase $hasBase
        $resolvedRewriteHTML = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('RewriteHTML') -Value $RewriteHTML -BaseValue $InputObject.RewriteHTML -HasBase $hasBase
        $resolvedRewriteCookies = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('RewriteCookies') -Value $RewriteCookies -BaseValue $InputObject.RewriteCookies -HasBase $hasBase
        $resolvedPassHostHeader = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('PassHostHeader') -Value $PassHostHeader -BaseValue $InputObject.PassHostHeader -HasBase $hasBase
        $resolvedIntrusionPrevention = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('IntrusionPrevention') -Value $IntrusionPrevention -BaseValue $InputObject.IntrusionPrevention -HasBase $hasBase
        $resolvedNDR = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('NDRActiveThreatIntelligence') -Value $NDRActiveThreatIntelligence -BaseValue $InputObject.NDRActiveThreatIntelligence -HasBase $hasBase
        $resolvedTrafficShapingPolicy = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('TrafficShapingPolicy') -Value $TrafficShapingPolicy -BaseValue $InputObject.TrafficShapingPolicy -HasBase $hasBase
        $resolvedResponseFieldSize = Resolve-SfosNetworkPolicyFieldValue -IsBound $PSBoundParameters.ContainsKey('ResponseFieldSize') -Value ([string]$ResponseFieldSize) -BaseValue $InputObject.ResponseFieldSize -HasBase $hasBase

        if (-not $resolvedHostedAddress) {
            throw "An HTTPBasedPolicy needs a HostedAddress, written as the interface host of the listening interface, for example '#Port2'."
        }
        if (-not $resolvedListenPort -or $resolvedListenPort -eq '0') {
            throw 'An HTTPBasedPolicy needs a ListenPort.'
        }

        $accessPathObjects = @()
        foreach ($entry in @($resolvedAccessPathList)) {
            if ($entry) {
                $accessPathObjects += ConvertTo-SfosFirewallRuleAccessPathObject -AccessPath $entry
            }
        }
        if ($accessPathObjects.Count -eq 0) {
            throw 'An HTTPBasedPolicy needs at least one AccessPath naming the web server behind the rule. The firewall refuses a rule without one.'
        }

        $exceptionObjects = @()
        foreach ($entry in @($resolvedExceptionList)) {
            if ($entry) {
                $exceptionObjects += ConvertTo-SfosFirewallRuleExceptionObject -Exception $entry
            }
        }

        return [PSCustomObject]@{
            HostedAddress               = [string]$resolvedHostedAddress
            HTTPS                       = $resolvedHTTPS
            Certificate                 = $resolvedCertificate
            ListenPort                  = [string]$resolvedListenPort
            RedirectHTTP                = $resolvedRedirectHTTP
            DomainList                  = [string[]]@($resolvedDomainList)
            AccessPathList              = [array]$accessPathObjects
            ExceptionList               = [array]$exceptionObjects
            ProtocolSecurity            = $resolvedProtocolSecurity
            CompressionSupport          = $resolvedCompressionSupport
            RewriteHTML                 = $resolvedRewriteHTML
            RewriteCookies              = $resolvedRewriteCookies
            PassHostHeader              = $resolvedPassHostHeader
            IntrusionPrevention         = $resolvedIntrusionPrevention
            NDRActiveThreatIntelligence = $resolvedNDR
            TrafficShapingPolicy        = $resolvedTrafficShapingPolicy
            ResponseFieldSize           = [string]$resolvedResponseFieldSize
            InterfaceUnavailable        = [string]$InputObject.InterfaceUnavailable
            BackendsUnavailable         = [string]$InputObject.BackendsUnavailable
        }
    }
}

<#
.SYNOPSIS
    Creates a new firewall rule on a Sophos Firewall.

.DESCRIPTION
    Creates a firewall rule on the appliance and inserts it into the rule base at the
    requested position. Build the policy subtree matching -PolicyType first, with
    New-SfosFirewallRuleNetworkPolicy, New-SfosFirewallRuleUserPolicy or
    New-SfosFirewallRuleHTTPBasedPolicy. The rule takes effect on live traffic as
    soon as it is created. It needs an open connection from Connect-SfosFirewall, or the
    connection parameters supplied directly, and an account with permission to change
    firewall rules.

.PARAMETER Name
    Required. Name of the firewall rule. 1 to 60 characters, no commas.

.PARAMETER Description
    Optional. Free-text description of the rule.

.PARAMETER IPFamily
    Optional. Internet Protocol version: IPv4 or IPv6. Default: IPv4.

.PARAMETER Status
    Required. Whether the rule is active: Enable or Disable.

.PARAMETER Position
    Required. Where to insert the rule: Top, Bottom, After or Before. Top inserts above every
    existing rule and moves all of them down one position, changing the evaluation order of
    the whole rule base.

.PARAMETER After
    Optional. Name of the existing rule this one is inserted after. Required when -Position
    is After.

.PARAMETER Before
    Optional. Name of the existing rule this one is inserted before. Required when -Position
    is Before.

.PARAMETER Section
    Optional. Policy section: Central_TOP, Local or Central_Bottom.

.PARAMETER PolicyType
    Required. Type of policy: Network, User or HTTPBased. Each type needs its own policy
    object: -NetworkPolicy, -UserPolicy or -HTTPBasedPolicy.

.PARAMETER NetworkPolicy
    Optional. NetworkPolicy object, built with New-SfosFirewallRuleNetworkPolicy. Required
    when -PolicyType is Network.

.PARAMETER UserPolicy
    Optional. UserPolicy object, built with New-SfosFirewallRuleUserPolicy. Required when
    -PolicyType is User.

.PARAMETER HTTPBasedPolicy
    Optional. HTTPBasedPolicy object, built with New-SfosFirewallRuleHTTPBasedPolicy. Required
    when -PolicyType is HTTPBased.

.PARAMETER Firewall
    Optional. Host name or IP address of the firewall. If omitted, the value from the current
    connection is used.

.PARAMETER Port
    Optional. TCP port of the management API, usually 4444. If omitted, the value from the
    current connection is used.

.PARAMETER Username
    Optional. User name for the API login. The account needs permission to change firewall
    rules. If omitted, the value from the current connection is used.

.PARAMETER Password
    Optional. Password for the API login, as a SecureString. If omitted, the value from the
    current connection is used.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the firewall certificate without validating it. Use this only for
    appliances that still present a self-signed certificate. If omitted, the certificate is
    validated.

.PARAMETER Session
    Optional. A session object from Connect-SfosFirewall, or the name of a session that was
    registered with Connect-SfosFirewall -Name. Use it to address a specific firewall when
    you work with more than one at a time. Any connection parameter you pass explicitly still
    takes precedence. If omitted, the stored default connection is used.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    None. The cmdlet writes no output and raises an error if the firewall rejects the create.

.NOTES
    Inserting a rule at Position Top moves every existing rule down by one position, changing
    the evaluation order of the whole rule base.

    A rule created with -Position Bottom is stored internally as After the last existing
    rule; Get-SfosFirewallRule later reports its Position as After, not Bottom.

.EXAMPLE
    $np = New-SfosFirewallRuleNetworkPolicy -SourceZone "LAN" -DestinationZone "WAN"
    New-SfosFirewallRule -Name "Allow-LAN-to-WAN" -Status Disable -Position Bottom -PolicyType Network -NetworkPolicy $np -WhatIf

    Shows what the call would create without sending it to the firewall.

.EXAMPLE
    $np = New-SfosFirewallRuleNetworkPolicy -SourceZone "LAN" -DestinationZone "WAN"
    New-SfosFirewallRule -Name "Allow-LAN-to-WAN" -Status Disable -Position Bottom -PolicyType Network -NetworkPolicy $np

    Creates a disabled firewall rule at the bottom of the rule base. The cmdlet asks for
    confirmation before it writes.

.EXAMPLE
    $up = New-SfosFirewallRuleUserPolicy -SourceZone "LAN" -DestinationZone "WAN" -Identity "Guest Group"
    New-SfosFirewallRule -Name "Guests-Internet" -Status Disable -Position Bottom -PolicyType User -UserPolicy $up

    Creates a disabled user rule that matches the members of the group 'Guest Group'.

.EXAMPLE
    $hp = New-SfosFirewallRuleHTTPBasedPolicy -HostedAddress "#Port2" -ListenPort 8080 -Domain "intranet.example.com" -AccessPath @{ Path = "/"; Backend = "Intranet-Server" }
    New-SfosFirewallRule -Name "Publish-Intranet" -Status Disable -Position Bottom -PolicyType HTTPBased -HTTPBasedPolicy $hp

    Creates a disabled HTTP-based rule that publishes the web server object 'Intranet-Server'.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Get-SfosFirewallRule

.LINK
    New-SfosFirewallRuleNetworkPolicy

.LINK
    New-SfosFirewallRuleUserPolicy

.LINK
    New-SfosFirewallRuleHTTPBasedPolicy
#>
function New-SfosFirewallRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [ValidateLength(0, 255)]
        [string]$Description,

        [ValidateSet('IPv4', 'IPv6')]
        [string]$IPFamily = 'IPv4',

        [Parameter(Mandatory)]
        [ValidateSet('Enable', 'Disable')]
        [string]$Status,

        [Parameter(Mandatory)]
        [ValidateSet('Top', 'Bottom', 'After', 'Before')]
        [string]$Position,

        [string]$After,

        [string]$Before,

        [ValidateSet('Central_TOP', 'Local', 'Central_Bottom')]
        [string]$Section,

        [Parameter(Mandatory)]
        [ValidateSet('User', 'Network', 'HTTPBased')]
        [string]$PolicyType,

        [PSCustomObject]$NetworkPolicy,

        [PSCustomObject]$UserPolicy,

        [PSCustomObject]$HTTPBasedPolicy,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    if ($Position -eq 'After' -and -not $After) {
        throw "FirewallRule '$Name': -Position After requires -After <existing rule name>."
    }
    if ($Position -eq 'Before' -and -not $Before) {
        throw "FirewallRule '$Name': -Position Before requires -Before <existing rule name>."
    }
    if ($PolicyType -eq 'Network' -and -not $NetworkPolicy) {
        throw "FirewallRule '$Name': -PolicyType Network requires -NetworkPolicy, built with New-SfosFirewallRuleNetworkPolicy."
    }
    if ($PolicyType -eq 'User' -and -not $UserPolicy) {
        throw "FirewallRule '$Name': -PolicyType User requires -UserPolicy, built with New-SfosFirewallRuleUserPolicy."
    }
    if ($PolicyType -eq 'HTTPBased' -and -not $HTTPBasedPolicy) {
        throw "FirewallRule '$Name': -PolicyType HTTPBased requires -HTTPBasedPolicy, built with New-SfosFirewallRuleHTTPBasedPolicy."
    }
    # A UserPolicy with MatchIdentity Disable is stored by the firewall as a Network rule, and
    # the API still answers 200 - the rule silently loses its type and its identity match.
    if ($PolicyType -eq 'User' -and $UserPolicy.MatchIdentity -ne 'Enable') {
        throw "FirewallRule '$Name': a UserPolicy needs MatchIdentity Enable. With Disable the firewall stores the rule as a Network rule and still reports success."
    }

    $rule = [PSCustomObject]@{
        Name            = $Name
        Description     = $Description
        IPFamily        = $IPFamily
        Status          = $Status
        Position        = $Position
        Section         = $Section
        After           = $After
        Before          = $Before
        PolicyType      = $PolicyType
        NetworkPolicy   = $NetworkPolicy
        UserPolicy      = $UserPolicy
        HTTPBasedPolicy = $HTTPBasedPolicy
    }

    $inner = ConvertTo-SfosFirewallRuleXml -Operation 'add' -Rule $rule

    if (-not $PSCmdlet.ShouldProcess("FirewallRule '$($Name)' on $($params.Firewall)", 'Create')) {
        return
    }

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Error creating FirewallRule object '$Name': $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRule' -Action 'create' -Target $Name
}

<#
.SYNOPSIS
    Updates an existing firewall rule on a Sophos Firewall.

.DESCRIPTION
    Updates an existing firewall rule on the appliance. You can supply the target rule name
    directly or through the pipeline. The cmdlet reads the rule first and writes it back
    complete, so a call that changes one field leaves the others as they are on the firewall -
    the API replaces the whole rule on every update and clears whatever a request omits.

    The rule's own PolicyType decides which fields apply: a Network rule takes the
    NetworkPolicy fields, a User rule the same fields plus the identity fields, an HTTP-based
    rule the web application firewall fields. Passing a field that does not belong to the
    rule's type is refused before anything is written. The type of an existing rule cannot be
    changed here; create a new rule instead.

    The change takes effect on live traffic as soon as it is written. It needs an open
    connection from Connect-SfosFirewall, or the connection parameters supplied directly, and
    an account with permission to change firewall rules.

.PARAMETER Name
    Required. Name of the target rule. Accepts pipeline input.

.PARAMETER Description
    Optional. New description text. If omitted, the existing description is kept.

.PARAMETER IPFamily
    Optional. Internet Protocol version: IPv4 or IPv6. If omitted, the existing value is
    kept.

.PARAMETER Status
    Optional. Whether the rule is active: Enable or Disable. If omitted, the existing value
    is kept.

.PARAMETER PolicyType
    Optional. The rule's policy type: Network, User or HTTPBased. It cannot be changed, so the
    value only serves as a check: if it does not match the type the firewall reports for the
    rule, the cmdlet throws and writes nothing. If omitted, the type read from the firewall is
    used.

.PARAMETER Position
    Optional. Where to move the rule: Top, Bottom, After or Before. If omitted, the existing
    Position, After and Before are kept unchanged. If supplied, changes the evaluation order
    of the rule base; Top additionally moves every other rule down one position.

.PARAMETER After
    Optional. Name of the existing rule to move this one after. Required when -Position is
    After.

.PARAMETER Before
    Optional. Name of the existing rule to move this one before. Required when -Position is
    Before.

.PARAMETER Section
    Optional. Policy section: Central_TOP, Local or Central_Bottom. If omitted, the existing
    value is kept.

.PARAMETER NetworkPolicy
    Optional. Complete replacement NetworkPolicy object, built with
    New-SfosFirewallRuleNetworkPolicy or taken from Get-SfosFirewallRule. Replaces the
    existing NetworkPolicy as a whole. If omitted, the existing NetworkPolicy is kept, and
    only the per-field NetworkPolicy parameters below, if passed, change individual fields on
    top of it. Only for a rule of type Network.

.PARAMETER UserPolicy
    Optional. Complete replacement UserPolicy object, built with New-SfosFirewallRuleUserPolicy
    or taken from Get-SfosFirewallRule. Behaves like -NetworkPolicy and is only for a rule of
    type User.

.PARAMETER HTTPBasedPolicy
    Optional. Complete replacement HTTPBasedPolicy object, built with
    New-SfosFirewallRuleHTTPBasedPolicy or taken from Get-SfosFirewallRule. Behaves like
    -NetworkPolicy and is only for a rule of type HTTPBased.

.PARAMETER Action
    Optional. Policy field: traffic handling action. Changes only this field; every other
    field of the policy is preserved.

.PARAMETER LogTraffic
    Optional. Policy field: whether to log traffic matching this rule.

.PARAMETER SkipLocalDestined
    Optional. Policy field: skip this rule when the firewall itself is the destination.

.PARAMETER SourceZone
    Optional. Policy field: source zone names. Replaces the whole source zone list.

.PARAMETER SourceNetwork
    Optional. Policy field: source network or host object names. Replaces the whole list.

.PARAMETER DestinationZone
    Optional. Policy field: destination zone names. Replaces the whole list.

.PARAMETER Schedule
    Optional. Policy field: name of the schedule object the rule is active during.

.PARAMETER Service
    Optional. Policy field: service object names. Replaces the whole service list.

.PARAMETER DestinationNetwork
    Optional. Policy field: destination network or host object names. Replaces the whole list.

.PARAMETER ExclusionSourceZone
    Optional. Policy field: source zone names the rule does not apply to. Replaces the whole
    list; pass an empty array to clear the exclusion.

.PARAMETER ExclusionSourceNetwork
    Optional. Policy field: source networks the rule does not apply to. Replaces the whole
    list.

.PARAMETER ExclusionDestinationZone
    Optional. Policy field: destination zone names the rule does not apply to. Replaces the
    whole list.

.PARAMETER ExclusionDestinationNetwork
    Optional. Policy field: destination networks the rule does not apply to. Replaces the
    whole list.

.PARAMETER ExclusionService
    Optional. Policy field: service object names the rule does not apply to. Replaces the
    whole list.

.PARAMETER MatchIdentity
    Optional. User rule field: whether the rule matches on user identity. Disable turns the
    rule into a Network rule on the firewall, so it is refused here.

.PARAMETER ShowCaptivePortal
    Optional. User rule field: accept traffic from unknown users and show the captive portal.

.PARAMETER Identity
    Optional. User rule field: names of the users or user groups the rule applies to. Replaces
    the whole list.

.PARAMETER DataAccounting
    Optional. User rule field: whether the traffic counts towards the user's data accounting.

.PARAMETER WebFilterInternetScheme
    Optional. User rule field: whether the user-based web filter policy is applied.

.PARAMETER ApplicationControlInternetScheme
    Optional. User rule field: whether the user-based application filter policy is applied.

.PARAMETER HostedAddress
    Optional. HTTP-based rule field: the interface host the firewall listens on, for example
    '#Port2'.

.PARAMETER ListenPort
    Optional. HTTP-based rule field: TCP port the firewall listens on, 1 to 65535.

.PARAMETER Domain
    Optional. HTTP-based rule field: fully qualified domain names the published web server
    answers for. Replaces the whole list.

.PARAMETER AccessPath
    Optional. HTTP-based rule field: site path routes, each a hashtable or object with Path,
    Backend and the optional path fields. Replaces the whole list.

.PARAMETER Exception
    Optional. HTTP-based rule field: web application firewall exceptions. Replaces the whole
    list; pass an empty array to remove every exception.

.PARAMETER HTTPS
    Optional. HTTP-based rule field: whether the firewall listens with TLS.

.PARAMETER Certificate
    Optional. HTTP-based rule field: name of the certificate presented when HTTPS is enabled.

.PARAMETER RedirectHTTP
    Optional. HTTP-based rule field: redirect plain HTTP requests to the HTTPS listener.

.PARAMETER ProtocolSecurity
    Optional. HTTP-based rule field: name of the web server protection policy.

.PARAMETER CompressionSupport
    Optional. HTTP-based rule field: pass compressed content through to the client.

.PARAMETER RewriteHTML
    Optional. HTTP-based rule field: rewrite links in returned pages. The firewall spells the
    off state of this field as 0, not Disable.

.PARAMETER RewriteCookies
    Optional. HTTP-based rule field: rewrite cookies of returned pages.

.PARAMETER PassHostHeader
    Optional. HTTP-based rule field: forward the client's Host header to the web server.

.PARAMETER TrafficShapingPolicy
    Optional. HTTP-based rule field: name of the traffic shaping policy, or None. Spelled
    correctly here, unlike -TrafficShappingPolicy of a Network or User rule.

.PARAMETER ResponseFieldSize
    Optional. HTTP-based rule field: maximum size in bytes of a single response header field.

.PARAMETER DSCPMarking
    Optional. Policy field: QoS packet classification, -1 to 63.

.PARAMETER WebFilter
    Optional. Policy field: name of the web filter policy, or None.

.PARAMETER WebCategoryBaseQoSPolicy
    Optional. Policy field: bandwidth limit toggle for web categories.

.PARAMETER BlockQuickQuic
    Optional. Policy field: block the QUIC protocol.

.PARAMETER ScanVirus
    Optional. Policy field: scan matching traffic for viruses.

.PARAMETER ZeroDayProtection
    Optional. Policy field: enable zero-day threat protection.

.PARAMETER ProxyMode
    Optional. Policy field: use the transparent web proxy.

.PARAMETER DecryptHTTPS
    Optional. Policy field: decrypt HTTPS traffic for inspection.

.PARAMETER ApplicationControl
    Optional. Policy field: name of the application control policy, or None.

.PARAMETER ApplicationBaseQoSPolicy
    Optional. Policy field: bandwidth limit toggle for application categories.

.PARAMETER IntrusionPrevention
    Optional. Policy field: name of the IPS policy, or None. Applies to every policy type.

.PARAMETER NDRActiveThreatIntelligence
    Optional. Policy field: enable active threat intelligence. Applies to every policy type.

.PARAMETER TrafficShappingPolicy
    Optional. Policy field of a Network or User rule: name of the traffic shaping policy, or
    None. The parameter name matches the wire element spelling used by the firewall.

.PARAMETER ScanSMTP
    Optional. Policy field: scan SMTP traffic.

.PARAMETER ScanSMTPS
    Optional. Policy field: scan SMTPS traffic.

.PARAMETER ScanIMAP
    Optional. Policy field: scan IMAP traffic.

.PARAMETER ScanIMAPS
    Optional. Policy field: scan IMAPS traffic.

.PARAMETER ScanPOP3
    Optional. Policy field: scan POP3 traffic.

.PARAMETER ScanPOP3S
    Optional. Policy field: scan POP3S traffic.

.PARAMETER ScanFTP
    Optional. Policy field: scan FTP traffic.

.PARAMETER SourceSecurityHeartbeat
    Optional. Policy field: require a source Security Heartbeat.

.PARAMETER MinimumSourceHBPermitted
    Optional. Policy field: minimum source health status permitted.

.PARAMETER DestSecurityHeartbeat
    Optional. Policy field: require a destination Security Heartbeat.

.PARAMETER MinimumDestinationHBPermitted
    Optional. Policy field: minimum destination health status permitted.

.PARAMETER Firewall
    Optional. Host name or IP address of the firewall. If omitted, the value from the current
    connection is used.

.PARAMETER Port
    Optional. TCP port of the management API, usually 4444. If omitted, the value from the
    current connection is used.

.PARAMETER Username
    Optional. User name for the API login. The account needs permission to change firewall
    rules. If omitted, the value from the current connection is used.

.PARAMETER Password
    Optional. Password for the API login, as a SecureString. If omitted, the value from the
    current connection is used.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the firewall certificate without validating it. Use this only for
    appliances that still present a self-signed certificate. If omitted, the certificate is
    validated.

.PARAMETER Session
    Optional. A session object from Connect-SfosFirewall, or the name of a session that was
    registered with Connect-SfosFirewall -Name. Use it to address a specific firewall when
    you work with more than one at a time. Any connection parameter you pass explicitly still
    takes precedence. If omitted, the stored default connection is used.

.INPUTS
    System.Management.Automation.PSCustomObject. Objects with a Name property, such as the
    output of Get-SfosFirewallRule, can be piped in.

.OUTPUTS
    None. The cmdlet writes no output and raises an error if the firewall rejects the update.

.NOTES
    The firewall replaces the whole rule on an update and answers with success either way, so
    every field the request leaves out is cleared. This cmdlet therefore reads the rule first
    and sends it back complete, Position, After and Before included.

    A rule's PolicyType cannot be changed by an update.

.EXAMPLE
    Set-SfosFirewallRule -Name "Allow-LAN-to-WAN" -ScanVirus Enable -WhatIf

    Shows what the call would change without sending it to the firewall.

.EXAMPLE
    Set-SfosFirewallRule -Name "Allow-LAN-to-WAN" -ScanVirus Enable

    Switches on virus scanning and leaves every other field of the rule untouched.

.EXAMPLE
    Set-SfosFirewallRule -Name "Allow-LAN-to-WAN" -ExclusionService "PING" -ExclusionDestinationZone "DMZ"

    Excludes PING traffic towards the DMZ from an existing rule.

.EXAMPLE
    Set-SfosFirewallRule -Name "Guests-Internet" -Identity "Guest Group","Contractors"

    Replaces the identity list of a user rule.

.EXAMPLE
    Set-SfosFirewallRule -Name "Publish-Intranet" -PassHostHeader Enable

    Switches on host header pass-through of an HTTP-based rule and keeps its site path routes
    and exceptions.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Get-SfosFirewallRule

.LINK
    New-SfosFirewallRuleNetworkPolicy

.LINK
    New-SfosFirewallRuleUserPolicy

.LINK
    New-SfosFirewallRuleHTTPBasedPolicy
#>
function Set-SfosFirewallRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateLength(0, 255)]
        [string]$Description,

        [ValidateSet('IPv4', 'IPv6')]
        [string]$IPFamily,

        [ValidateSet('Enable', 'Disable')]
        [string]$Status,

        # One parameter set, no parameter sets by policy type: with pipeline input PowerShell
        # fixes the set before it binds properties, so a set-specific parameter would never be
        # bound for a piped rule. The type is checked against the rule read from the firewall
        # in the process block instead.
        [ValidateSet('Network', 'User', 'HTTPBased')]
        [string]$PolicyType,

        [ValidateSet('Top', 'Bottom', 'After', 'Before')]
        [string]$Position,

        [string]$After,

        [string]$Before,

        [ValidateSet('Central_TOP', 'Local', 'Central_Bottom')]
        [string]$Section,

        [Parameter(ValueFromPipelineByPropertyName)]
        [PSCustomObject]$NetworkPolicy,

        [Parameter(ValueFromPipelineByPropertyName)]
        [PSCustomObject]$UserPolicy,

        [Parameter(ValueFromPipelineByPropertyName)]
        [PSCustomObject]$HTTPBasedPolicy,

        # Per-field policy parameters. None of these carry a default - see .PARAMETER
        # NetworkPolicy and the merge logic in the process block below: only a field the caller
        # actually passed (checked via $PSBoundParameters.ContainsKey, never a truthiness test)
        # overrides the base, everything else is copied from the current rule (or the policy
        # object, if given). A default here would make that field look "passed" on every call
        # and silently reset it on every update.
        [ValidateSet('Accept', 'Reject', 'Drop')]
        [string]$Action,

        [ValidateSet('Enable', 'Disable')]
        [string]$LogTraffic,

        [ValidateSet('Enable', 'Disable')]
        [string]$SkipLocalDestined,

        [string[]]$SourceZone,

        [string[]]$SourceNetwork,

        [string[]]$DestinationZone,

        [string]$Schedule,

        [string[]]$Service,

        [string[]]$DestinationNetwork,

        [string[]]$ExclusionSourceZone,

        [string[]]$ExclusionSourceNetwork,

        [string[]]$ExclusionDestinationZone,

        [string[]]$ExclusionDestinationNetwork,

        [string[]]$ExclusionService,

        [ValidateRange(-1, 63)]
        [int]$DSCPMarking,

        [string]$WebFilter,

        [string]$WebCategoryBaseQoSPolicy,

        [ValidateSet('Enable', 'Disable')]
        [string]$BlockQuickQuic,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanVirus,

        [ValidateSet('Enable', 'Disable')]
        [string]$ZeroDayProtection,

        [ValidateSet('Enable', 'Disable')]
        [string]$ProxyMode,

        [ValidateSet('Enable', 'Disable')]
        [string]$DecryptHTTPS,

        [string]$ApplicationControl,

        [string]$ApplicationBaseQoSPolicy,

        [string]$IntrusionPrevention,

        [ValidateSet('Enable', 'Disable')]
        [string]$NDRActiveThreatIntelligence,

        [string]$TrafficShappingPolicy,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanSMTP,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanSMTPS,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanIMAP,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanIMAPS,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanPOP3,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanPOP3S,

        [ValidateSet('Enable', 'Disable')]
        [string]$ScanFTP,

        [ValidateSet('Enable', 'Disable')]
        [string]$SourceSecurityHeartbeat,

        [ValidateSet('No Restriction', 'GREEN', 'YELLOW')]
        [string]$MinimumSourceHBPermitted,

        [ValidateSet('Enable', 'Disable')]
        [string]$DestSecurityHeartbeat,

        [ValidateSet('No Restriction', 'GREEN', 'YELLOW')]
        [string]$MinimumDestinationHBPermitted,

        # User rule fields
        [ValidateSet('Enable', 'Disable')]
        [string]$MatchIdentity,

        [ValidateSet('Enable', 'Disable')]
        [string]$ShowCaptivePortal,

        [string[]]$Identity,

        [ValidateSet('Enable', 'Disable')]
        [string]$DataAccounting,

        [ValidateSet('Enable', 'Disable')]
        [string]$WebFilterInternetScheme,

        [ValidateSet('Enable', 'Disable')]
        [string]$ApplicationControlInternetScheme,

        # HTTP-based rule fields
        [string]$HostedAddress,

        [ValidateRange(1, 65535)]
        [int]$ListenPort,

        [string[]]$Domain,

        [object[]]$AccessPath,

        [object[]]$Exception,

        [ValidateSet('Enable', 'Disable')]
        [string]$HTTPS,

        [string]$Certificate,

        [ValidateSet('Enable', 'Disable')]
        [string]$RedirectHTTP,

        [string]$ProtocolSecurity,

        [ValidateSet('Enable', 'Disable')]
        [string]$CompressionSupport,

        [ValidateSet('Enable', '0')]
        [string]$RewriteHTML,

        [ValidateSet('Enable', 'Disable')]
        [string]$RewriteCookies,

        [ValidateSet('Enable', 'Disable')]
        [string]$PassHostHeader,

        [string]$TrafficShapingPolicy,

        [int]$ResponseFieldSize,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    begin {
        $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

        # Names of the builder cmdlets' per-field parameters, used below to forward only the
        # ones the caller actually bound and to refuse a field that does not belong to the
        # rule's type. Kept in one place so the field lists cannot drift from the parameter
        # block above.
        $trafficPolicyFieldNames = @(
            'Action', 'LogTraffic', 'SkipLocalDestined', 'SourceZone', 'SourceNetwork',
            'DestinationZone', 'Schedule', 'Service', 'DestinationNetwork',
            'ExclusionSourceZone', 'ExclusionSourceNetwork', 'ExclusionDestinationZone',
            'ExclusionDestinationNetwork', 'ExclusionService', 'DSCPMarking', 'WebFilter',
            'WebCategoryBaseQoSPolicy', 'BlockQuickQuic', 'ScanVirus', 'ZeroDayProtection',
            'ProxyMode', 'DecryptHTTPS', 'ApplicationControl', 'ApplicationBaseQoSPolicy',
            'IntrusionPrevention', 'NDRActiveThreatIntelligence', 'TrafficShappingPolicy',
            'ScanSMTP', 'ScanSMTPS', 'ScanIMAP', 'ScanIMAPS', 'ScanPOP3', 'ScanPOP3S',
            'ScanFTP', 'SourceSecurityHeartbeat', 'MinimumSourceHBPermitted',
            'DestSecurityHeartbeat', 'MinimumDestinationHBPermitted'
        )

        $userPolicyFieldNames = @(
            'MatchIdentity', 'ShowCaptivePortal', 'Identity', 'DataAccounting',
            'WebFilterInternetScheme', 'ApplicationControlInternetScheme'
        )

        # IntrusionPrevention and NDRActiveThreatIntelligence exist in the HTTPBasedPolicy
        # subtree as well, so they stay allowed for that type.
        $httpBasedPolicyFieldNames = @(
            'HostedAddress', 'ListenPort', 'Domain', 'AccessPath', 'Exception', 'HTTPS',
            'Certificate', 'RedirectHTTP', 'ProtocolSecurity', 'CompressionSupport',
            'RewriteHTML', 'RewriteCookies', 'PassHostHeader', 'TrafficShapingPolicy',
            'ResponseFieldSize', 'IntrusionPrevention', 'NDRActiveThreatIntelligence'
        )

        $allPolicyFieldNames = @($trafficPolicyFieldNames + $userPolicyFieldNames + $httpBasedPolicyFieldNames | Select-Object -Unique)
    }

    process {
        if ($PSBoundParameters.ContainsKey('Position')) {
            if ($Position -eq 'After' -and -not $PSBoundParameters.ContainsKey('After')) {
                throw "FirewallRule '$Name': -Position After requires -After <existing rule name>."
            }
            if ($Position -eq 'Before' -and -not $PSBoundParameters.ContainsKey('Before')) {
                throw "FirewallRule '$Name': -Position Before requires -Before <existing rule name>."
            }
        }

        # SFOS replaces the whole entity on update - anything not sent is cleared on the
        # firewall, Position/After/Before included. So read the current rule first and
        # override only what the caller actually passed.
        $existing = @(Get-SfosFirewallRule -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The FirewallRule object '$Name' was not found."
        }

        $targetRule = $existing[0].PSObject.Copy()
        $actualPolicyType = [string]$targetRule.PolicyType

        if ($PSBoundParameters.ContainsKey('PolicyType') -and $PolicyType -ne $actualPolicyType) {
            throw "FirewallRule '$Name' has PolicyType '$actualPolicyType', not '$PolicyType'. The policy type of an existing rule cannot be changed; create a new rule instead."
        }

        switch ($actualPolicyType) {
            'Network' {
                $allowedFieldNames = $trafficPolicyFieldNames
                $policyParameterName = 'NetworkPolicy'
            }
            'User' {
                $allowedFieldNames = @($trafficPolicyFieldNames + $userPolicyFieldNames)
                $policyParameterName = 'UserPolicy'
            }
            'HTTPBased' {
                $allowedFieldNames = $httpBasedPolicyFieldNames
                $policyParameterName = 'HTTPBasedPolicy'
            }
            default {
                throw "FirewallRule '$Name' has PolicyType '$actualPolicyType', which this module does not know. Expected Network, User or HTTPBased."
            }
        }

        $wrongFieldNames = @($allPolicyFieldNames | Where-Object -FilterScript {
                $PSBoundParameters.ContainsKey($_) -and $allowedFieldNames -notcontains $_
            })
        if ($wrongFieldNames.Count -gt 0) {
            throw "FirewallRule '$Name' has PolicyType '$actualPolicyType'. These parameters belong to another policy type and were not written: $($wrongFieldNames -join ', ')."
        }

        foreach ($otherPolicyName in @('NetworkPolicy', 'UserPolicy', 'HTTPBasedPolicy')) {
            if ($otherPolicyName -ne $policyParameterName -and $PSBoundParameters.ContainsKey($otherPolicyName) -and $PSBoundParameters[$otherPolicyName]) {
                throw "FirewallRule '$Name' has PolicyType '$actualPolicyType', so -$otherPolicyName does not apply to it. Use -$policyParameterName."
            }
        }

        if ($PSBoundParameters.ContainsKey('Description')) {
            $targetRule.Description = $Description
        }
        if ($PSBoundParameters.ContainsKey('IPFamily')) {
            $targetRule.IPFamily = $IPFamily
        }
        if ($PSBoundParameters.ContainsKey('Status')) {
            $targetRule.Status = $Status
        }
        if ($PSBoundParameters.ContainsKey('Section')) {
            $targetRule.Section = $Section
        }
        if ($PSBoundParameters.ContainsKey('Position')) {
            # Position, After and Before travel together - changing one without the other two
            # would either leave a stale After/Before pointing nowhere in particular, or lose
            # it entirely. Only replace all three when the caller actually asked to move the
            # rule.
            $targetRule.Position = $Position
            if ($Position -eq 'After') {
                $targetRule.After = $After
                $targetRule.Before = ''
            }
            elseif ($Position -eq 'Before') {
                $targetRule.Before = $Before
                $targetRule.After = ''
            }
            else {
                $targetRule.After = ''
                $targetRule.Before = ''
            }
        }

        # Per-field policy merge. The policy object parameter (if given) or the rule's current
        # policy is the base; each per-field parameter overrides only its own field on top of
        # that base - see .PARAMETER NetworkPolicy. Forwarded through the builder cmdlet's
        # -InputObject so the field-by-field precedence (Resolve-SfosNetworkPolicyFieldValue)
        # lives in one place instead of being duplicated here.
        #
        # Design choice: the policy object and the per-field parameters are not mutually
        # exclusive. Combining them lets a caller start from a hand-built policy and still
        # tweak one field in the same call. Rejecting the combination would guard against a
        # typo but forces an extra round trip for that case, and the "$PSBoundParameters wins"
        # rule already makes the outcome for every field unambiguous, so a rebuild is used
        # instead of a rejection.
        $policyOverrides = @{}
        foreach ($fieldName in $allowedFieldNames) {
            if ($PSBoundParameters.ContainsKey($fieldName)) {
                $policyOverrides[$fieldName] = $PSBoundParameters[$fieldName]
            }
        }

        if ($PSBoundParameters.ContainsKey($policyParameterName) -or $policyOverrides.Count -gt 0) {
            $policyBase = $targetRule.$policyParameterName
            if ($PSBoundParameters.ContainsKey($policyParameterName)) {
                $policyBase = $PSBoundParameters[$policyParameterName]
            }

            switch ($actualPolicyType) {
                'Network' {
                    $targetRule.NetworkPolicy = New-SfosFirewallRuleNetworkPolicy -InputObject $policyBase @policyOverrides
                }
                'User' {
                    $targetRule.UserPolicy = New-SfosFirewallRuleUserPolicy -InputObject $policyBase @policyOverrides
                }
                'HTTPBased' {
                    $targetRule.HTTPBasedPolicy = New-SfosFirewallRuleHTTPBasedPolicy -InputObject $policyBase @policyOverrides
                }
            }
        }

        # A UserPolicy with MatchIdentity Disable is stored by the firewall as a Network rule,
        # and the API still answers 200 - the rule silently loses its type.
        if ($actualPolicyType -eq 'User' -and $targetRule.UserPolicy.MatchIdentity -ne 'Enable') {
            throw "FirewallRule '$Name': a user rule needs MatchIdentity Enable. With Disable the firewall turns it into a Network rule and still reports success."
        }

        $inner = ConvertTo-SfosFirewallRuleXml -Operation 'update' -Rule $targetRule

        if (-not $PSCmdlet.ShouldProcess("FirewallRule '$($Name)' on $($params.Firewall)", 'Edit')) {
            return
        }

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Error updating FirewallRule object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRule' -Action 'edit' -Target $Name
    }
    end {
    }
}

<#
.SYNOPSIS
    Removes a firewall rule from a Sophos Firewall.

.DESCRIPTION
    Deletes a firewall rule by name. Works for any PolicyType, since removal only needs the
    rule's name. It needs an open connection from Connect-SfosFirewall, or the connection
    parameters supplied directly, and an account with permission to change firewall rules.
    The change removes the rule from the rule base immediately and cannot be undone from
    within this module; recreate the rule with New-SfosFirewallRule if it was removed by
    mistake.

.PARAMETER Name
    Required. Name of the target rule. Accepts pipeline input.

.PARAMETER Firewall
    Optional. Host name or IP address of the firewall. If omitted, the value from the current
    connection is used.

.PARAMETER Port
    Optional. TCP port of the management API, usually 4444. If omitted, the value from the
    current connection is used.

.PARAMETER Username
    Optional. User name for the API login. The account needs permission to change firewall
    rules. If omitted, the value from the current connection is used.

.PARAMETER Password
    Optional. Password for the API login, as a SecureString. If omitted, the value from the
    current connection is used.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the firewall certificate without validating it. Use this only for
    appliances that still present a self-signed certificate. If omitted, the certificate is
    validated.

.PARAMETER Session
    Optional. A session object from Connect-SfosFirewall, or the name of a session that was
    registered with Connect-SfosFirewall -Name. Use it to address a specific firewall when
    you work with more than one at a time. Any connection parameter you pass explicitly still
    takes precedence. If omitted, the stored default connection is used.

.INPUTS
    System.Management.Automation.PSCustomObject. Objects with a Name property, such as the
    output of Get-SfosFirewallRule, can be piped in.

.OUTPUTS
    None. The cmdlet writes no output and raises an error if the firewall rejects the
    removal.

.EXAMPLE
    Remove-SfosFirewallRule -Name "Allow-LAN-to-WAN" -WhatIf

    Shows what the call would remove without sending it to the firewall.

.EXAMPLE
    Get-SfosFirewallRule -NameLike "Allow-LAN-to-WAN" | Remove-SfosFirewallRule

    Removes the rules whose name contains 'Allow-LAN-to-WAN'. The cmdlet asks for
    confirmation before it writes.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Get-SfosFirewallRule
#>
function Remove-SfosFirewallRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        # Connection parameters (optional - use stored context if not provided)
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
        if (-not $PSCmdlet.ShouldProcess("FirewallRule '$Name' on $($params.Firewall)", 'Remove')) {
            return
        }

        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $inner = @"
<Remove>
  <FirewallRule>
    <Name>$nameEsc</Name>
  </FirewallRule>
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
            throw "Error removing FirewallRule object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRule' -Action 'remove' -Target $Name
    }
    end {
    }
}

#endregion


#region FirewallRuleGroup

<#
        .SYNOPSIS
        Retrieves firewall rule group objects from a Sophos Firewall.

        .DESCRIPTION
        Returns the firewall rule groups defined on the firewall. A firewall rule group
        collects several firewall rules under one name, for easier review and management. It
        only reads; nothing on the firewall changes. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly. You can combine
        several filters; the result always matches all of them.

        .PARAMETER NameLike
        Optional. Returns only groups whose name contains the given text anywhere. This is a
        substring match, not a wildcard pattern. If omitted, the name is not used to filter.

        .PARAMETER DescriptionLike
        Optional. Returns only groups whose description contains the given text anywhere.
        Applied on the client. If omitted, the description is not used to filter.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs read permission for firewall
        rule groups. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER AsXml
        Optional. Returns the raw XML elements sent by the firewall instead of PowerShell
        objects.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per firewall rule group, with
        the properties Name, Description, SecurityPolicyList, Policytype, SourceZones and
        DestinationZones. Returns System.Xml.XmlElement when -AsXml is used, and an empty
        array when no group matches.

        .NOTES
        The firewall itself evaluates at most one of several filters server-side; every
        filter passed here is re-applied on the client so the result matches all of them.

        .EXAMPLE
        Get-SfosFirewallRuleGroup

        Lists every firewall rule group on the firewall of the current connection.

        .EXAMPLE
        Get-SfosFirewallRuleGroup -NameLike "Internal"

        Lists the groups whose name contains 'Internal'.

        .EXAMPLE
        Get-SfosFirewallRuleGroup -NameLike "Internal" -AsXml

        Returns the raw XML of the matching groups, for example to check a field the
        standard output does not contain.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        New-SfosFirewallRuleGroup

        .LINK
        Set-SfosFirewallRuleGroup
#>
function Get-SfosFirewallRuleGroup {
    [CmdletBinding()]
    param(
        # Functional parameters
        [string]$NameLike,
        [string]$DescriptionLike,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        # Output parameters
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
  <FirewallRuleGroup>
    $filterXml
  </FirewallRuleGroup>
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
        throw "Error retrieving FirewallRuleGroup objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content

    # Without this check, a firewall error - missing permission, invalid filter, server
    # error - would be read as an empty result. This also affects the Set and member
    # cmdlets, which call back into this function to read the current state: they would
    # report "object not found" instead of the real error.
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRuleGroup' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/FirewallRuleGroup[Name]' | ForEach-Object -Process {
        $_.Node
    }

    # Client-side filtering, combined with AND. Only the first <key> of the first
    # <Filter> is evaluated by SFOS, and unsupported keys are ignored altogether,
    # so every filter is re-applied here on the returned nodes.
    if ($NameLike) {
        $nodes = @($nodes | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }
    if ($DescriptionLike) {
        $nodes = @($nodes | Where-Object -FilterScript { $_.Description -like "*$DescriptionLike*" })
    }

    if ($AsXml) {
        return @($nodes)
    }

    $firewallRuleGroupObjects = @()
    foreach ($node in $nodes) {
        $firewallRuleGroupObjects += [PSCustomObject]@{
            Name                = $node.Name
            Description         = $node.Description
            # @() plus the emptiness filter, not a bare cast: SFOS omits the wrapper element
            # entirely when the list is empty, and casting the resulting $null to [string[]]
            # yields @('') - a one-element array holding an empty string, which reads as a
            # member that is not there. Section 7 asks for @().
            SecurityPolicyList  = [string[]]@($node.SecurityPolicyList | Select-Object -ExpandProperty SecurityPolicy -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            Policytype          = $node.Policytype
            SourceZones         = [string[]]@($node.SourceZones | Select-Object -ExpandProperty Zone -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            DestinationZones    = [string[]]@($node.DestinationZones | Select-Object -ExpandProperty Zone -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
        }
    }

    return $firewallRuleGroupObjects
}

<#
        .SYNOPSIS
        Creates a new firewall rule group on a Sophos Firewall.

        .DESCRIPTION
        Creates a firewall rule group that collects one or more firewall rules under one
        name, for easier review and management. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with permission to change firewall rule groups. After creation, use
        Add-SfosFirewallRuleGroupMember to add further members.

        .PARAMETER Name
        Required. Name of the firewall rule group. 1 to 150 characters, no commas.

        .PARAMETER Description
        Optional. Free-text description of the group. Up to 255 characters.

        .PARAMETER Members
        Optional. Names of the firewall rules to include in the group.

        .PARAMETER Policytype
        Optional. Policy type classification: User/network rule, Network rule, User rule, WAF
        rule or Any.

        .PARAMETER SourceZones
        Optional. Source zone names allowed for the group.

        .PARAMETER DestinationZones
        Optional. Destination zone names for the group.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change
        firewall rule groups. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        create.

        .EXAMPLE
        New-SfosFirewallRuleGroup -Name "Branch-Office-Rules" -Description "Rules for branch office traffic" -WhatIf

        Shows what the call would create without sending it to the firewall.

        .EXAMPLE
        New-SfosFirewallRuleGroup -Name "Branch-Office-Rules" -Description "Rules for branch office traffic"

        Creates an empty rule group. The cmdlet asks for confirmation before it writes.

        .EXAMPLE
        New-SfosFirewallRuleGroup -Name "Branch-Office-Rules"
        Add-SfosFirewallRuleGroupMember -Name "Branch-Office-Rules" -Members "Allow-Branch-VPN"

        Creates a group and then adds a member rule to it.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosFirewallRuleGroup

        .LINK
        Add-SfosFirewallRuleGroupMember
#>
function New-SfosFirewallRuleGroup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateLength(1, 150)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [ValidateLength(0, 255)]
        [string]$Description,

        [string[]]$members,

        [ValidateSet('User/network rule', 'Network rule', 'User rule', 'WAF rule', 'Any')]
        [string]$Policytype,

        [string[]]$SourceZones,

        [string[]]$DestinationZones,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name
    $descEsc = ConvertTo-SfosXmlEscaped -Text $Description

    $xmlMember = ''
    foreach ($member in $members) {
        if (-not $member) {
            continue
        }
        if ($member.Length -gt 60) {
            throw "Member '$member' must be 60 characters or fewer."
        }
        if ($member -match ',') {
            throw "Member '$member' cannot contain a comma."
        }
        $mEsc = ConvertTo-SfosXmlEscaped -Text $member
        $xmlMember += "<SecurityPolicy>$mEsc</SecurityPolicy>"
    }

    $policytypeXml = ''
    if ($Policytype) {
        $policytypeXml = "<Policytype>$(ConvertTo-SfosXmlEscaped -Text $Policytype)</Policytype>"
    }

    $sourceZonesXml = ''
    if ($SourceZones) {
        $zoneXml = ''
        foreach ($zone in $SourceZones) {
            if (-not $zone) {
                continue
            }
            $zoneXml += "<Zone>$(ConvertTo-SfosXmlEscaped -Text $zone)</Zone>"
        }
        $sourceZonesXml = "<SourceZones>$zoneXml</SourceZones>"
    }

    $destinationZonesXml = ''
    if ($DestinationZones) {
        $zoneXml = ''
        foreach ($zone in $DestinationZones) {
            if (-not $zone) {
                continue
            }
            $zoneXml += "<Zone>$(ConvertTo-SfosXmlEscaped -Text $zone)</Zone>"
        }
        $destinationZonesXml = "<DestinationZones>$zoneXml</DestinationZones>"
    }

    $inner = @"
<Set operation="add">
  <FirewallRuleGroup>
    <Name>$nameEsc</Name>
    <Description>$descEsc</Description>
    <SecurityPolicyList>
        $xmlMember
    </SecurityPolicyList>
    $sourceZonesXml
    $destinationZonesXml
    $policytypeXml
  </FirewallRuleGroup>
</Set>
"@

    if (-not $PSCmdlet.ShouldProcess("FirewallRuleGroup '$($Name)' on $($params.Firewall)", 'Create')) {
        return
    }

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Error creating FirewallRuleGroup object '$Name': $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRuleGroup' -Action 'create' -Target $Name
}

<#
        .SYNOPSIS
        Updates an existing firewall rule group on a Sophos Firewall.

        .DESCRIPTION
        Updates an existing firewall rule group. You can supply the target group name
        directly or through the pipeline. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with permission to change firewall rule groups.

        .PARAMETER Name
        Required. Name of the target group. Accepts pipeline input.

        .PARAMETER Description
        Optional. New description text. If omitted, the existing description is kept.

        .PARAMETER Members
        Optional. Firewall rule names to set as the group's members, replacing the whole
        list. If omitted, the existing members are kept.

        .PARAMETER Policytype
        Optional. Policy type classification. If omitted, the existing value is kept.

        .PARAMETER SourceZones
        Optional. Source zone names, replacing the whole list. If omitted, the existing value
        is kept.

        .PARAMETER DestinationZones
        Optional. Destination zone names, replacing the whole list. If omitted, the existing
        value is kept.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change
        firewall rule groups. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        System.Management.Automation.PSCustomObject. Objects with a Name property, such as
        the output of Get-SfosFirewallRuleGroup, can be piped in.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .NOTES
        The firewall replaces the whole group object on update; any field the request does
        not send is cleared. The cmdlet reads the current group first and keeps whatever you
        do not explicitly pass; to clear a field, pass it explicitly with an empty value.

        The -Members value is sent as a full replacement, but on this firmware the
        SecurityPolicyList is append-only: shortening the list does not remove members, it
        only reorders them. Use Remove-SfosFirewallRuleGroupMember to actually remove one.

        .EXAMPLE
        Set-SfosFirewallRuleGroup -Name "Branch-Office-Rules" -Description "Updated description" -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosFirewallRuleGroup -Name "Branch-Office-Rules" -Description "Updated description"

        Changes only the description; the members are preserved. The cmdlet asks for
        confirmation before it writes.

        .EXAMPLE
        Get-SfosFirewallRuleGroup -NameLike "Branch-Office-Rules" | Set-SfosFirewallRuleGroup -Policytype "Any"

        Changes the policy type classification of the matching groups.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosFirewallRuleGroup
#>
function Set-SfosFirewallRuleGroup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 150)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateLength(0, 255)]
        [string]$Description,

        [Parameter(ValueFromPipelineByPropertyName)]
        [Alias('SecurityPolicyList')]
        [string[]]$members,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateSet('User/network rule', 'Network rule', 'User rule', 'WAF rule', 'Any')]
        [string]$Policytype,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string[]]$SourceZones,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string[]]$DestinationZones,

        # Connection parameters (optional - use stored context if not provided)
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
        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        # SFOS replaces the whole entity on update - anything not sent is cleared on the
        # firewall. So read the current group first and override only what the caller
        # actually passed.
        $existing = @(Get-SfosFirewallRuleGroup -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The FirewallRuleGroup object '$Name' was not found."
        }

        $targetDescription = if ($PSBoundParameters.ContainsKey('Description')) {
            $Description
        }
        else {
            [string]$existing[0].Description
        }

        $targetMembers = if ($PSBoundParameters.ContainsKey('members')) {
            @($members)
        }
        else {
            @($existing[0].SecurityPolicyList)
        }

        $targetPolicytype = if ($PSBoundParameters.ContainsKey('Policytype')) {
            $Policytype
        }
        else {
            [string]$existing[0].Policytype
        }

        $targetSourceZones = if ($PSBoundParameters.ContainsKey('SourceZones')) {
            @($SourceZones)
        }
        else {
            @($existing[0].SourceZones)
        }

        $targetDestinationZones = if ($PSBoundParameters.ContainsKey('DestinationZones')) {
            @($DestinationZones)
        }
        else {
            @($existing[0].DestinationZones)
        }

        $descEsc = ConvertTo-SfosXmlEscaped -Text $targetDescription

        $xmlMember = ''
        foreach ($member in $targetMembers) {
            if (-not $member) {
                continue
            }
            if ($member.Length -gt 60) {
                throw "Member '$member' must be 60 characters or fewer."
            }
            if ($member -match ',') {
                throw "Member '$member' cannot contain a comma."
            }
            $mEsc = ConvertTo-SfosXmlEscaped -Text $member
            $xmlMember += "<SecurityPolicy>$mEsc</SecurityPolicy>"
        }

        $policytypeXml = ''
        if ($targetPolicytype) {
            $policytypeXml = "<Policytype>$(ConvertTo-SfosXmlEscaped -Text $targetPolicytype)</Policytype>"
        }

        $sourceZonesXml = ''
        if (@($targetSourceZones | Where-Object { $_ }).Count -gt 0) {
            $zoneXml = ''
            foreach ($zone in $targetSourceZones) {
                if (-not $zone) {
                    continue
                }
                $zoneXml += "<Zone>$(ConvertTo-SfosXmlEscaped -Text $zone)</Zone>"
            }
            $sourceZonesXml = "<SourceZones>$zoneXml</SourceZones>"
        }

        $destinationZonesXml = ''
        if (@($targetDestinationZones | Where-Object { $_ }).Count -gt 0) {
            $zoneXml = ''
            foreach ($zone in $targetDestinationZones) {
                if (-not $zone) {
                    continue
                }
                $zoneXml += "<Zone>$(ConvertTo-SfosXmlEscaped -Text $zone)</Zone>"
            }
            $destinationZonesXml = "<DestinationZones>$zoneXml</DestinationZones>"
        }

        $inner = @"
<Set operation="update">
  <FirewallRuleGroup>
    <Name>$nameEsc</Name>
    <Description>$descEsc</Description>
    <SecurityPolicyList>
        $xmlMember
    </SecurityPolicyList>
    $sourceZonesXml
    $destinationZonesXml
    $policytypeXml
  </FirewallRuleGroup>
</Set>
"@

        if (-not $PSCmdlet.ShouldProcess("FirewallRuleGroup '$($Name)' on $($params.Firewall)", 'Edit')) {
            return
        }

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Error updating FirewallRuleGroup object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRuleGroup' -Action 'edit' -Target $Name
    }
    end {
    }
}

<#
        .SYNOPSIS
        Removes a firewall rule group from a Sophos Firewall.

        .DESCRIPTION
        Deletes a firewall rule group by name. The member firewall rules themselves are not
        deleted. It needs an open connection from Connect-SfosFirewall, or the connection
        parameters supplied directly, and an account with permission to change firewall rule
        groups.

        .PARAMETER Name
        Required. Name of the target group. Accepts pipeline input.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change
        firewall rule groups. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        System.Management.Automation.PSCustomObject. Objects with a Name property, such as
        the output of Get-SfosFirewallRuleGroup, can be piped in.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        removal.

        .EXAMPLE
        Remove-SfosFirewallRuleGroup -Name "Branch-Office-Rules" -WhatIf

        Shows what the call would remove without sending it to the firewall.

        .EXAMPLE
        Get-SfosFirewallRuleGroup -NameLike "Branch-Office-Rules" | Remove-SfosFirewallRuleGroup

        Removes the groups whose name contains 'Branch-Office-Rules'. The cmdlet asks for
        confirmation before it writes.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosFirewallRuleGroup
#>
function Remove-SfosFirewallRuleGroup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 150)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        # Connection parameters (optional - use stored context if not provided)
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
        if (-not $PSCmdlet.ShouldProcess("FirewallRuleGroup '$Name' on $($params.Firewall)", 'Remove')) {
            return
        }

        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $inner = @"
<Remove>
  <FirewallRuleGroup>
    <Name>$nameEsc</Name>
  </FirewallRuleGroup>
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
            throw "Error removing FirewallRuleGroup object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRuleGroup' -Action 'remove' -Target $Name
    }
    end {
    }
}

<#
        .SYNOPSIS
        Adds member rules to an existing firewall rule group on a Sophos Firewall.

        .DESCRIPTION
        Adds firewall rules to a firewall rule group. A firewall rule belongs to at most one
        group; adding it to this group removes it from any group it currently belongs to. It
        needs an open connection from Connect-SfosFirewall, or the connection parameters
        supplied directly, and an account with permission to change firewall rule groups.

        .PARAMETER Name
        Required. Name of the target group. Accepts pipeline input.

        .PARAMETER Members
        Required. Firewall rule names to add.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change
        firewall rule groups. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        System.Management.Automation.PSCustomObject. Objects with a Name property, such as
        the output of Get-SfosFirewallRuleGroup, can be piped in.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .EXAMPLE
        Add-SfosFirewallRuleGroupMember -Name "Branch-Office-Rules" -Members "Allow-Branch-VPN","Allow-Branch-DNS" -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Add-SfosFirewallRuleGroupMember -Name "Branch-Office-Rules" -Members "Allow-Branch-VPN","Allow-Branch-DNS"

        Adds two firewall rules to the group. The cmdlet asks for confirmation before it
        writes.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosFirewallRuleGroup

        .LINK
        Remove-SfosFirewallRuleGroupMember
#>
function Add-SfosFirewallRuleGroupMember {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 150)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$members,

        # Connection parameters (optional - use stored context if not provided)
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
        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $firewallRuleGroup = Get-SfosFirewallRuleGroup -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -NameLike $Name `
            -SkipCertificateCheck:$params.SkipCertificateCheck

        # -NameLike is a substring match, so narrow the result down to the exact group
        $firewallRuleGroup = @($firewallRuleGroup | Where-Object -FilterScript { $_.Name -eq $Name })

        if ($firewallRuleGroup.Count -eq 0) {
            throw "The FirewallRuleGroup object '$Name' was not found."
        }

        $firewallRuleGroup = $firewallRuleGroup[0]

        # Prefill existing members. SFOS applies the member list as a whole - a
        # <Set operation="update"> replaces it instead of appending - so the current
        # members must be written back together with the new ones.
        $groupMembers = @()
        $groupMembers += $firewallRuleGroup.SecurityPolicyList
        $groupMembers += $members
        $groupMembers = $groupMembers | Where-Object -FilterScript { $_ } | Select-Object -Unique

        $xmlMember = ''
        foreach ($member in $groupMembers) {
            if (-not $member) {
                continue
            }
            if ($member.Length -gt 60) {
                throw "Member '$member' must be 60 characters or fewer."
            }
            if ($member -match ',') {
                throw "Member '$member' cannot contain a comma."
            }
            $memberEsc = ConvertTo-SfosXmlEscaped -Text $member
            $xmlMember += "<SecurityPolicy>$memberEsc</SecurityPolicy>"
        }

        # SFOS replaces the whole entity on update - an element that is not sent is
        # cleared on the firewall. Without carrying these over, changing the member
        # list would silently wipe Description, Policytype and the zone lists.
        $descriptionXml = ''
        if ($firewallRuleGroup.Description) {
            $descriptionXml = "<Description>$(ConvertTo-SfosXmlEscaped -Text $firewallRuleGroup.Description)</Description>"
        }

        $policytypeXml = ''
        if ($firewallRuleGroup.Policytype) {
            $policytypeXml = "<Policytype>$(ConvertTo-SfosXmlEscaped -Text $firewallRuleGroup.Policytype)</Policytype>"
        }

        $sourceZonesXml = ''
        if (@($firewallRuleGroup.SourceZones | Where-Object { $_ }).Count -gt 0) {
            $zoneXml = ''
            foreach ($zone in $firewallRuleGroup.SourceZones) {
                if (-not $zone) {
                    continue
                }
                $zoneXml += "<Zone>$(ConvertTo-SfosXmlEscaped -Text $zone)</Zone>"
            }
            $sourceZonesXml = "<SourceZones>$zoneXml</SourceZones>"
        }

        $destinationZonesXml = ''
        if (@($firewallRuleGroup.DestinationZones | Where-Object { $_ }).Count -gt 0) {
            $zoneXml = ''
            foreach ($zone in $firewallRuleGroup.DestinationZones) {
                if (-not $zone) {
                    continue
                }
                $zoneXml += "<Zone>$(ConvertTo-SfosXmlEscaped -Text $zone)</Zone>"
            }
            $destinationZonesXml = "<DestinationZones>$zoneXml</DestinationZones>"
        }

        $inner = @"
<Set operation="update">
    <FirewallRuleGroup>
        <Name>$nameEsc</Name>
        $descriptionXml
        <SecurityPolicyList>
            $xmlMember
        </SecurityPolicyList>
        $sourceZonesXml
        $destinationZonesXml
        $policytypeXml
    </FirewallRuleGroup>
</Set>
"@

        if (-not $PSCmdlet.ShouldProcess("FirewallRuleGroup '$($Name)' on $($params.Firewall)", 'Add members')) {
            return
        }

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Error adding members to FirewallRuleGroup '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRuleGroup' -Action 'add members' -Target $Name
    }
}

<#
        .SYNOPSIS
        Removes member rules from an existing firewall rule group on a Sophos Firewall.

        .DESCRIPTION
        Removes firewall rules from the member list of a firewall rule group and verifies
        that the removal actually took effect. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with permission to change firewall rule groups. A rule leaves its group automatically
        when the rule itself is deleted, and a group cannot be deleted while it still has
        members.

        .PARAMETER Name
        Required. Name of the target group. Accepts pipeline input.

        .PARAMETER Members
        Required. Firewall rule names to remove from the group.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change
        firewall rule groups. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        System.Management.Automation.PSCustomObject. Objects with a Name property, such as
        the output of Get-SfosFirewallRuleGroup, can be piped in.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the members are not actually
        removed.

        .NOTES
        The member list update on the firewall only adds members; sending a shorter list does
        not remove anything, it only reorders the list. This cmdlet therefore reads the group
        back after the update and raises an error if any requested member is still present,
        rather than reporting a success that did not happen.

        .EXAMPLE
        Remove-SfosFirewallRuleGroupMember -Name "Branch-Office-Rules" -Members "Allow-Branch-DNS" -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Remove-SfosFirewallRuleGroupMember -Name "Branch-Office-Rules" -Members "Allow-Branch-DNS"

        Removes one firewall rule from the group. The cmdlet asks for confirmation before it
        writes.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosFirewallRuleGroup

        .LINK
        Add-SfosFirewallRuleGroupMember
#>
function Remove-SfosFirewallRuleGroupMember {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 150)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$members,

        # Connection parameters (optional - use stored context if not provided)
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
        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $firewallRuleGroup = Get-SfosFirewallRuleGroup -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -NameLike $Name `
            -SkipCertificateCheck:$params.SkipCertificateCheck

        $firewallRuleGroup = @($firewallRuleGroup | Where-Object -FilterScript { $_.Name -eq $Name })

        if ($firewallRuleGroup.Count -eq 0) {
            throw "The FirewallRuleGroup object '$Name' was not found."
        }

        $firewallRuleGroup = $firewallRuleGroup[0]

        if (@($firewallRuleGroup.SecurityPolicyList).Count -eq 0) {
            # Nothing to remove
            return
        }

        $groupMembers = [Collections.ArrayList]@()
        $groupMembers.AddRange([string[]]@($firewallRuleGroup.SecurityPolicyList))

        foreach ($member in $members) {
            [int]$indexMember = $groupMembers.IndexOf($member)

            if ($indexMember -ne -1) {
                $groupMembers.RemoveAt($indexMember)
            }
        }

        $xmlMember = ''
        foreach ($member in $groupMembers) {
            if (-not $member) {
                continue
            }
            if ($member.Length -gt 60) {
                throw "Member '$member' must be 60 characters or fewer."
            }
            if ($member -match ',') {
                throw "Member '$member' cannot contain a comma."
            }
            $memberEsc = ConvertTo-SfosXmlEscaped -Text $member
            $xmlMember += "<SecurityPolicy>$memberEsc</SecurityPolicy>"
        }

        # 'update' with the complete remaining list, not 'remove': SFOS replaces the
        # member list with whatever is sent.
        $descriptionXml = ''
        if ($firewallRuleGroup.Description) {
            $descriptionXml = "<Description>$(ConvertTo-SfosXmlEscaped -Text $firewallRuleGroup.Description)</Description>"
        }

        $policytypeXml = ''
        if ($firewallRuleGroup.Policytype) {
            $policytypeXml = "<Policytype>$(ConvertTo-SfosXmlEscaped -Text $firewallRuleGroup.Policytype)</Policytype>"
        }

        $sourceZonesXml = ''
        if (@($firewallRuleGroup.SourceZones | Where-Object { $_ }).Count -gt 0) {
            $zoneXml = ''
            foreach ($zone in $firewallRuleGroup.SourceZones) {
                if (-not $zone) {
                    continue
                }
                $zoneXml += "<Zone>$(ConvertTo-SfosXmlEscaped -Text $zone)</Zone>"
            }
            $sourceZonesXml = "<SourceZones>$zoneXml</SourceZones>"
        }

        $destinationZonesXml = ''
        if (@($firewallRuleGroup.DestinationZones | Where-Object { $_ }).Count -gt 0) {
            $zoneXml = ''
            foreach ($zone in $firewallRuleGroup.DestinationZones) {
                if (-not $zone) {
                    continue
                }
                $zoneXml += "<Zone>$(ConvertTo-SfosXmlEscaped -Text $zone)</Zone>"
            }
            $destinationZonesXml = "<DestinationZones>$zoneXml</DestinationZones>"
        }

        $inner = @"
<Set operation="update">
    <FirewallRuleGroup>
        <Name>$nameEsc</Name>
        $descriptionXml
        <SecurityPolicyList>
            $xmlMember
        </SecurityPolicyList>
        $sourceZonesXml
        $destinationZonesXml
        $policytypeXml
    </FirewallRuleGroup>
</Set>
"@

        if (-not $PSCmdlet.ShouldProcess("FirewallRuleGroup '$($Name)' on $($params.Firewall)", 'Remove members')) {
            return
        }

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Error removing members from FirewallRuleGroup '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'FirewallRuleGroup' -Action 'remove members' -Target $Name

        # Read back and check, because a 200 does not mean the members are gone. On SFOS 22.0
        # the SecurityPolicyList is append-only: sending a shorter list, an empty
        # <SecurityPolicyList/> or no wrapper at all all answer 200 and leave every member in
        # place - only their order changes. Without this check the cmdlet would report
        # success while the group is unchanged, which is worse than failing outright.
        $after = @(Get-SfosFirewallRuleGroup -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })
        if ($after.Count -gt 0) {
            $stillThere = @($members | Where-Object -FilterScript { $_ -and (@($after[0].SecurityPolicyList) -contains $_) })
            if ($stillThere.Count -gt 0) {
                throw ("Removing members from FirewallRuleGroup '$Name' did not take effect: " +
                    "$($stillThere -join ', ') is still a member. The firewall accepted the request " +
                    'with status 200, but on this firmware the member list of a rule group only ever ' +
                    'grows - a shorter list is ignored. Remove the rule itself, or delete and recreate ' +
                    'the group with the members you want.')
            }
        }
    }
}

#endregion

#region NATRule

<#
        .SYNOPSIS
        Retrieves NAT rules from a Sophos Firewall.

        .DESCRIPTION
        Returns the NAT rules defined on the firewall. A NAT rule translates the source or
        destination address of matching traffic. It only reads; nothing on the firewall
        changes. It needs an open connection from Connect-SfosFirewall, or the connection
        parameters supplied directly. You can combine several filters; the result always
        matches all of them.

        .PARAMETER NameLike
        Optional. Returns only rules whose name contains the given text anywhere. This is a
        substring match, not a wildcard pattern. If omitted, the name is not used to filter.

        .PARAMETER DescriptionLike
        Optional. Returns only rules whose description contains the given text anywhere.
        Applied on the client. If omitted, the description is not used to filter.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs read permission for NAT
        rules. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER AsXml
        Optional. Returns the raw XML elements sent by the firewall instead of PowerShell
        objects.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per NAT rule, with the
        properties Name, Description, IPFamily, Status, Position, After, Before,
        LinkedFirewallrule, TranslatedSource, TranslatedDestination, TranslatedService,
        OverrideInterfaceNATPolicy, InboundInterfaces, OutboundInterfaces,
        OriginalSourceNetworks, OriginalDestinationNetworks, OriginalServices, NATMethod,
        HealthCheck, ProbeMethod, ProbePort, ProbeInterval, ResponseTimeOut,
        DeactivateHostAfter and InterfaceNATPolicyList (objects with Interface and
        TranslatedSource). Returns System.Xml.XmlElement when -AsXml is used, and an empty
        array when no rule matches.

        .NOTES
        The Status property is the rule's own Enable/Disable flag, not an indicator of API
        success or failure.

        The firewall itself evaluates at most one of several filters server-side; every
        filter passed here is re-applied on the client so the result matches all of them.

        OriginalSourceNetworks, OriginalDestinationNetworks and OriginalServices come back
        empty for a rule that matches Any; the firewall only returns these elements once real
        values are set. NATMethod, HealthCheck and the ProbeMethod/ProbePort/ProbeInterval/
        ResponseTimeOut/DeactivateHostAfter load-balancing fields come back empty unless the
        rule's TranslatedDestination is an address range or list.

        NATMethod comes back as its named value (for example Round-robin) on a rule set
        through the XML API, but as a plain digit (for example 0) on a rule the web admin
        console created; this cmdlet passes either representation through unchanged.

        .EXAMPLE
        Get-SfosNATRule

        Lists every NAT rule on the firewall of the current connection.

        .EXAMPLE
        Get-SfosNATRule -NameLike "SNAT"

        Lists the rules whose name contains 'SNAT'.

        .EXAMPLE
        Get-SfosNATRule -NameLike "SNAT" -AsXml

        Returns the raw XML of the matching rules, for example to check a field the standard
        output does not contain.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        New-SfosNATRule

        .LINK
        Set-SfosNATRule
#>
function Get-SfosNATRule {
    [CmdletBinding()]
    param(
        # Functional parameters
        [string]$NameLike,
        [string]$DescriptionLike,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        # Output parameters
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
  <NATRule>
    $filterXml
  </NATRule>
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
        throw "Error retrieving NATRule objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content

    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'NATRule' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/NATRule[Name]' | ForEach-Object -Process {
        $_.Node
    }

    # Client-side filtering, combined with AND. Only the first <key> of the first
    # <Filter> is evaluated by SFOS, and unsupported keys are ignored altogether,
    # so every filter is re-applied here on the returned nodes.
    if ($NameLike) {
        $nodes = @($nodes | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }
    if ($DescriptionLike) {
        $nodes = @($nodes | Where-Object -FilterScript { $_.Description -like "*$DescriptionLike*" })
    }

    if ($AsXml) {
        return @($nodes)
    }

    $natRuleObjects = @()
    foreach ($node in $nodes) {
        $afterName = $null
        if ($node.After) {
            $afterName = $node.After.Name
        }
        $beforeName = $null
        if ($node.Before) {
            $beforeName = $node.Before.Name
        }

        # See Get-SfosFirewallRuleGroup: a bare cast of the missing wrapper turns into
        # @(''), not @().
        $interfaceNatPolicyList = @()
        foreach ($override in @($node.InterfaceNATPolicyList.Override)) {
            if (-not $override) {
                continue
            }
            $interfaceNatPolicyList += [PSCustomObject]@{
                Interface        = [string]$override.specific_interface
                TranslatedSource = [string]$override.specific_translatedsourceid
            }
        }

        $natRuleObjects += [PSCustomObject]@{
            Name                        = $node.Name
            Description                 = $node.Description
            IPFamily                    = $node.IPFamily
            Status                      = $node.Status
            Position                    = $node.Position
            After                       = $afterName
            Before                      = $beforeName
            LinkedFirewallrule          = $node.LinkedFirewallrule
            TranslatedSource            = $node.TranslatedSource
            TranslatedDestination       = $node.TranslatedDestination
            TranslatedService           = $node.TranslatedService
            OverrideInterfaceNATPolicy  = $node.OverrideInterfaceNATPolicy
            InboundInterfaces           = [string[]]@($node.InboundInterfaces | Select-Object -ExpandProperty Interface -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            OutboundInterfaces          = [string[]]@($node.OutboundInterfaces | Select-Object -ExpandProperty Interface -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            OriginalSourceNetworks      = [string[]]@($node.OriginalSourceNetworks | Select-Object -ExpandProperty Network -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            OriginalDestinationNetworks = [string[]]@($node.OriginalDestinationNetworks | Select-Object -ExpandProperty Network -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            OriginalServices            = [string[]]@($node.OriginalServices | Select-Object -ExpandProperty Service -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            NATMethod                   = [string]$node.NATMethod
            HealthCheck                 = [string]$node.HealthCheck
            ProbeMethod                 = [string]$node.LoadBalance.ProbeMethod
            ProbePort                   = [string]$node.LoadBalance.Port
            ProbeInterval               = [string]$node.LoadBalance.ProbeInterval
            ResponseTimeOut             = [string]$node.LoadBalance.ResponseTimeOut
            DeactivateHostAfter         = [string]$node.LoadBalance.DeactivateHostAfter
            InterfaceNATPolicyList      = [PSCustomObject[]]@($interfaceNatPolicyList)
        }
    }

    return $natRuleObjects
}

<#
.SYNOPSIS
    Builds the load-balancing and original-traffic XML for a NATRule. Internal helper, not
    exported.

.DESCRIPTION
    Renders OriginalSourceNetworks, OriginalDestinationNetworks, OriginalServices, NATMethod,
    HealthCheck, LoadBalance and InterfaceNATPolicyList as NATRule XML fragments, so New- and
    Set-SfosNATRule send an identical shape. Every value is escaped here. Each list wrapper is
    only emitted when the list is non-empty, and LoadBalance is only emitted when at least one
    of its five fields carries a value; an empty or absent input therefore omits the element,
    which is how the firewall clears an already-set field on update.

.PARAMETER Name
    Name of the NATRule, used only in the error message for a malformed
    -InterfaceNATPolicyList entry.

.PARAMETER OriginalSourceNetworks
    Original source network or host object names, before translation.

.PARAMETER OriginalDestinationNetworks
    Original destination network or host object names, before translation.

.PARAMETER OriginalServices
    Original service object names, before translation.

.PARAMETER NATMethod
    Load-balancing method used when TranslatedDestination is an address range or list.

.PARAMETER HealthCheck
    Whether load-balancing health checks are enabled.

.PARAMETER ProbeMethod
    Health check probe protocol.

.PARAMETER ProbePort
    Health check probe TCP port, as a string.

.PARAMETER ProbeInterval
    Seconds between health check probes, as a string.

.PARAMETER ResponseTimeOut
    Seconds to wait for a health check response, as a string.

.PARAMETER DeactivateHostAfter
    Number of failed probes before a host is deactivated, as a string.

.PARAMETER InterfaceNATPolicyList
    Per-interface NAT overrides. Each entry must be a PSCustomObject or Hashtable carrying
    Interface and TranslatedSource - the shape Get-SfosNATRule returns.
#>
function ConvertTo-SfosNATRuleAdvancedXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$Name,

        [string[]]$OriginalSourceNetworks,
        [string[]]$OriginalDestinationNetworks,
        [string[]]$OriginalServices,
        [string]$NATMethod,
        [string]$HealthCheck,
        [string]$ProbeMethod,
        [string]$ProbePort,
        [string]$ProbeInterval,
        [string]$ResponseTimeOut,
        [string]$DeactivateHostAfter,
        [object[]]$InterfaceNATPolicyList
    )

    $origSourceXml = ''
    $items = ''
    foreach ($net in @($OriginalSourceNetworks)) {
        if (-not $net) {
            continue
        }
        $items += "<Network>$(ConvertTo-SfosXmlEscaped -Text $net)</Network>"
    }
    if ($items) {
        $origSourceXml = "<OriginalSourceNetworks>$items</OriginalSourceNetworks>"
    }

    $origDestinationXml = ''
    $items = ''
    foreach ($net in @($OriginalDestinationNetworks)) {
        if (-not $net) {
            continue
        }
        $items += "<Network>$(ConvertTo-SfosXmlEscaped -Text $net)</Network>"
    }
    if ($items) {
        $origDestinationXml = "<OriginalDestinationNetworks>$items</OriginalDestinationNetworks>"
    }

    $origServicesXml = ''
    $items = ''
    foreach ($svc in @($OriginalServices)) {
        if (-not $svc) {
            continue
        }
        $items += "<Service>$(ConvertTo-SfosXmlEscaped -Text $svc)</Service>"
    }
    if ($items) {
        $origServicesXml = "<OriginalServices>$items</OriginalServices>"
    }

    $natMethodXml = ''
    if ($NATMethod) {
        $natMethodXml = "<NATMethod>$(ConvertTo-SfosXmlEscaped -Text $NATMethod)</NATMethod>"
    }

    $healthCheckXml = ''
    if ($HealthCheck) {
        $healthCheckXml = "<HealthCheck>$(ConvertTo-SfosXmlEscaped -Text $HealthCheck)</HealthCheck>"
    }

    $loadBalanceXml = ''
    if ($ProbeMethod -or $ProbePort -or $ProbeInterval -or $ResponseTimeOut -or $DeactivateHostAfter) {
        $probeMethodEsc = ConvertTo-SfosXmlEscaped -Text $ProbeMethod
        $probePortEsc = ConvertTo-SfosXmlEscaped -Text $ProbePort
        $probeIntervalEsc = ConvertTo-SfosXmlEscaped -Text $ProbeInterval
        $responseTimeOutEsc = ConvertTo-SfosXmlEscaped -Text $ResponseTimeOut
        $deactivateHostAfterEsc = ConvertTo-SfosXmlEscaped -Text $DeactivateHostAfter
        $loadBalanceXml = "<LoadBalance><ProbeMethod>$probeMethodEsc</ProbeMethod><Port>$probePortEsc</Port><ProbeInterval>$probeIntervalEsc</ProbeInterval><ResponseTimeOut>$responseTimeOutEsc</ResponseTimeOut><DeactivateHostAfter>$deactivateHostAfterEsc</DeactivateHostAfter></LoadBalance>"
    }

    $interfacePolicyXml = ''
    $overrideItems = ''
    foreach ($entry in @($InterfaceNATPolicyList)) {
        if (-not $entry) {
            continue
        }

        if ($entry -is [System.Collections.IDictionary]) {
            $interfaceValue = $entry['Interface']
            $translatedSourceValue = $entry['TranslatedSource']
        }
        else {
            $interfaceValue = $entry.Interface
            $translatedSourceValue = $entry.TranslatedSource
        }

        if (-not $interfaceValue -or -not $translatedSourceValue) {
            throw "NATRule '$Name': -InterfaceNATPolicyList entries need Interface and TranslatedSource keys."
        }

        $overrideItems += "<Override><specific_interface>$(ConvertTo-SfosXmlEscaped -Text ([string]$interfaceValue))</specific_interface><specific_translatedsourceid>$(ConvertTo-SfosXmlEscaped -Text ([string]$translatedSourceValue))</specific_translatedsourceid></Override>"
    }
    if ($overrideItems) {
        $interfacePolicyXml = "<InterfaceNATPolicyList>$overrideItems</InterfaceNATPolicyList>"
    }

    return $origSourceXml + $origDestinationXml + $origServicesXml + $natMethodXml + $healthCheckXml + $loadBalanceXml + $interfacePolicyXml
}

<#
        .SYNOPSIS
        Creates a new NAT rule on a Sophos Firewall.

        .DESCRIPTION
        Creates a NAT rule that translates the source or destination address of matching
        traffic. It needs an open connection from Connect-SfosFirewall, or the connection
        parameters supplied directly, and an account with permission to change NAT rules.
        -CreateLoopbackRule and -CreateReflexiveRule additionally create a second,
        independent NAT rule each, mirroring the checkboxes the web admin console offers
        next to the main rule; see .NOTES for how those rules are named and derived.

        .PARAMETER Name
        Required. Name of the NAT rule. 1 to 60 characters, no commas.

        .PARAMETER Description
        Optional. Free-text description of the rule. Up to 255 characters.

        .PARAMETER IPFamily
        Optional. IP address family: IPv4 or IPv6. Default: IPv4.

        .PARAMETER Status
        Optional. Whether the rule is enabled: Enable or Disable. Default: Enable.

        .PARAMETER Position
        Optional. Where to insert the rule relative to the existing rule list: Top, Bottom,
        After or Before. Default: Bottom. After and Before require -After or -Before to name
        the reference rule.

        .PARAMETER After
        Optional. Name of the existing NAT rule after which this rule is inserted. Required
        when -Position is After.

        .PARAMETER Before
        Optional. Name of the existing NAT rule before which this rule is inserted. Required
        when -Position is Before.

        .PARAMETER LinkedFirewallrule
        Optional. Name of the firewall rule this NAT rule is linked to.

        .PARAMETER TranslatedSource
        Optional. Translated source address: the keyword Original (no translation), the
        keyword MASQ (masquerade behind the outbound interface), or the name of an existing
        host object of type IPAddress or IPRange to translate to. Default: Original.

        .PARAMETER TranslatedDestination
        Optional. Translated destination address: the keyword Original (no translation), or
        the name of an existing host object of type IPAddress, IPRange, IPList or FQDN to
        translate to. An object of type IPRange or IPList requires -NATMethod. Default:
        Original.

        .PARAMETER TranslatedService
        Optional. Translated service: Original or the name of a service object.
        Default: Original.

        .PARAMETER OverrideInterfaceNATPolicy
        Optional. Whether to override the interface-level NAT policy: Enable or Disable.
        Default: Disable.

        .PARAMETER InboundInterfaces
        Optional. Inbound interface names.

        .PARAMETER OutboundInterfaces
        Optional. Outbound interface names.

        .PARAMETER OriginalSourceNetworks
        Optional. Source network or host object names to match before translation. If
        omitted, the rule matches any source.

        .PARAMETER OriginalDestinationNetworks
        Optional. Destination network or host object names to match before translation. If
        omitted, the rule matches any destination.

        .PARAMETER OriginalServices
        Optional. Service object names to match before translation. If omitted, the rule
        matches any service.

        .PARAMETER NATMethod
        Optional. Load-balancing method across a translated address range or list:
        Round-robin, First_alive, Random, StickyIP or OnetoOne. Required by the firewall when
        -TranslatedDestination is IPRange or IPList; without it the create fails. Sending it
        for any other -TranslatedDestination is accepted but silently discarded by the
        firewall.

        .PARAMETER HealthCheck
        Optional. Whether load-balancing health checks are enabled: Enable or Disable. Only
        meaningful together with -NATMethod.

        .PARAMETER ProbeMethod
        Optional. Health check probe protocol: TCP or ICMP. Maps to the LoadBalance/ProbeMethod
        API field.

        .PARAMETER ProbePort
        Optional. Health check probe TCP port, 1 to 65535. Maps to the LoadBalance/Port API
        field; the parameter is not named -Port to avoid colliding with the connection
        parameter of the same name.

        .PARAMETER ProbeInterval
        Optional. Seconds between health check probes, 5 to 65535. Maps to the
        LoadBalance/ProbeInterval API field.

        .PARAMETER ResponseTimeOut
        Optional. Seconds to wait for a health check response, 1 to 10. Maps to the
        LoadBalance/ResponseTimeOut API field.

        .PARAMETER DeactivateHostAfter
        Optional. Number of failed probes before a host is deactivated, 1 to 10. Maps to the
        LoadBalance/DeactivateHostAfter API field.

        .PARAMETER InterfaceNATPolicyList
        Optional. Per-interface NAT overrides. Each entry is a PSCustomObject or Hashtable
        with Interface and TranslatedSource keys - the shape Get-SfosNATRule returns for this
        property. Only takes effect while -OverrideInterfaceNATPolicy is Enable.

        .PARAMETER CreateLoopbackRule
        Optional. Also creates a second, independent NAT rule that lets internal clients
        reach the translated destination using its externally translated address, the way
        the "Create loopback rule" checkbox on the web admin console does. Requires
        -TranslatedDestination to be set to something other than Original, -TranslatedSource
        to be Original and -OriginalSourceNetworks to be empty. If the main rule is created
        successfully but the loopback rule fails, the cmdlet throws without rolling back the
        main rule.

        .PARAMETER CreateReflexiveRule
        Optional. Also creates a second, independent NAT rule for the return path of the
        translated destination, the way the "Create reflexive rule" checkbox on the web admin
        console does. Requires -TranslatedDestination to be set to something other than
        Original. If the main rule is created successfully but the reflexive rule fails, the
        cmdlet throws without rolling back the main rule.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change NAT
        rules. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        create.

        .NOTES
        -TranslatedSource and -TranslatedDestination accept only the keywords documented
        above or the name of an existing host object; the cmdlet does not check against the
        firewall that a named object exists or is of the type -NATMethod assumes.

        A -TranslatedDestination of IPRange or IPList requires -NATMethod; the firewall
        answers 501 without it. -NATMethod is otherwise accepted but silently discarded.

        -CreateLoopbackRule and -CreateReflexiveRule reproduce, through ordinary NATRule
        create calls, what the web admin console does when its equivalent checkboxes are
        ticked: the console itself does not send these as fields of the main rule, it issues
        one additional create per checkbox through its own undocumented transport. The
        resulting rules created here are named Loopback_NAT_<Name> and Reflexive_NAT_<Name>,
        truncated to 50 characters. This omits the running rule number the console includes
        (Loopback_NAT<id>_<Name>) because the XML API does not return an entity ID on create;
        do not expect these names to match rules the console created for the same main rule.
        Both are always appended at the bottom of the rule list; the console's own ordering
        of the two relative to each other and to the main rule is not reproduced.

        .EXAMPLE
        New-SfosNATRule -Name "SNAT-LAN-to-WAN" -TranslatedSource "MASQ" -Status Disable -Position Bottom -WhatIf

        Shows what the call would create without sending it to the firewall.

        .EXAMPLE
        New-SfosNATRule -Name "SNAT-LAN-to-WAN" -TranslatedSource "MASQ" -Status Disable -Position Bottom

        Creates a disabled masquerade rule at the bottom of the rule list. The cmdlet asks
        for confirmation before it writes.

        .EXAMPLE
        New-SfosNATRule -Name "DNAT-Range" -TranslatedDestination IPRange -NATMethod Round-robin -HealthCheck Enable -ProbeMethod TCP -ProbePort 80 -ProbeInterval 30 -ResponseTimeOut 5 -DeactivateHostAfter 3 -Status Disable

        Creates a disabled destination NAT rule that load-balances across an address range,
        with TCP health checks on port 80.

        .EXAMPLE
        New-SfosNATRule -Name "DNAT-Web" -TranslatedDestination "Web-Server-01" -CreateLoopbackRule -CreateReflexiveRule

        Creates a destination NAT rule and, in two further create calls, the matching
        loopback and reflexive rules the web admin console would offer on the same screen.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosNATRule
#>
function New-SfosNATRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [ValidateLength(0, 255)]
        [string]$Description,

        [ValidateSet('IPv4', 'IPv6')]
        [string]$IPFamily = 'IPv4',

        [ValidateSet('Enable', 'Disable')]
        [string]$Status = 'Enable',

        [ValidateSet('Top', 'Bottom', 'After', 'Before')]
        [string]$Position = 'Bottom',

        [string]$After,

        [string]$Before,

        [string]$LinkedFirewallrule,

        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$TranslatedSource = 'Original',

        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$TranslatedDestination = 'Original',

        [string]$TranslatedService = 'Original',

        [ValidateSet('Enable', 'Disable')]
        [string]$OverrideInterfaceNATPolicy = 'Disable',

        [string[]]$InboundInterfaces,

        [string[]]$OutboundInterfaces,

        [string[]]$OriginalSourceNetworks,

        [string[]]$OriginalDestinationNetworks,

        [string[]]$OriginalServices,

        [ValidateSet('Round-robin', 'First_alive', 'Random', 'StickyIP', 'OnetoOne')]
        [string]$NATMethod,

        [ValidateSet('Enable', 'Disable')]
        [string]$HealthCheck,

        [ValidateSet('TCP', 'ICMP')]
        [string]$ProbeMethod,

        [ValidateRange(1, 65535)]
        [int]$ProbePort,

        [ValidateRange(5, 65535)]
        [int]$ProbeInterval,

        [ValidateRange(1, 10)]
        [int]$ResponseTimeOut,

        [ValidateRange(1, 10)]
        [int]$DeactivateHostAfter,

        [object[]]$InterfaceNATPolicyList,

        [switch]$CreateLoopbackRule,

        [switch]$CreateReflexiveRule,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    if ($Position -eq 'After' -and -not $After) {
        throw "NATRule '$Name': -Position 'After' requires -After to name the reference rule."
    }
    if ($Position -eq 'Before' -and -not $Before) {
        throw "NATRule '$Name': -Position 'Before' requires -Before to name the reference rule."
    }

    if (($CreateLoopbackRule -or $CreateReflexiveRule) -and $TranslatedDestination -eq 'Original') {
        throw "NATRule '$Name': -CreateLoopbackRule and -CreateReflexiveRule require -TranslatedDestination to be set to something other than 'Original'."
    }
    if ($CreateLoopbackRule -and $OriginalSourceNetworks) {
        throw "NATRule '$Name': -CreateLoopbackRule requires -OriginalSourceNetworks to be empty; the rule must match Any as its original source."
    }
    if ($CreateLoopbackRule -and $TranslatedSource -ne 'Original') {
        throw "NATRule '$Name': -CreateLoopbackRule requires -TranslatedSource to be 'Original'."
    }

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters
    $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name
    $descEsc = ConvertTo-SfosXmlEscaped -Text $Description
    $linkedEsc = ConvertTo-SfosXmlEscaped -Text $LinkedFirewallrule
    $translatedSourceEsc = ConvertTo-SfosXmlEscaped -Text $TranslatedSource
    $translatedDestinationEsc = ConvertTo-SfosXmlEscaped -Text $TranslatedDestination
    $translatedServiceEsc = ConvertTo-SfosXmlEscaped -Text $TranslatedService

    $afterXml = ''
    if ($Position -eq 'After') {
        $afterXml = "<After><Name>$(ConvertTo-SfosXmlEscaped -Text $After)</Name></After>"
    }
    $beforeXml = ''
    if ($Position -eq 'Before') {
        $beforeXml = "<Before><Name>$(ConvertTo-SfosXmlEscaped -Text $Before)</Name></Before>"
    }

    $linkedXml = ''
    if ($LinkedFirewallrule) {
        $linkedXml = "<LinkedFirewallrule>$linkedEsc</LinkedFirewallrule>"
    }

    $inboundXml = ''
    if ($InboundInterfaces) {
        $interfaceXml = ''
        foreach ($interfaceName in $InboundInterfaces) {
            if (-not $interfaceName) {
                continue
            }
            $interfaceXml += "<Interface>$(ConvertTo-SfosXmlEscaped -Text $interfaceName)</Interface>"
        }
        $inboundXml = "<InboundInterfaces>$interfaceXml</InboundInterfaces>"
    }

    $outboundXml = ''
    if ($OutboundInterfaces) {
        $interfaceXml = ''
        foreach ($interfaceName in $OutboundInterfaces) {
            if (-not $interfaceName) {
                continue
            }
            $interfaceXml += "<Interface>$(ConvertTo-SfosXmlEscaped -Text $interfaceName)</Interface>"
        }
        $outboundXml = "<OutboundInterfaces>$interfaceXml</OutboundInterfaces>"
    }

    # int parameters with no bound value default to 0, which stringifies to a truthy "0" -
    # only convert to a string when the caller actually passed the parameter, so an unset
    # probe field stays empty and LoadBalance is omitted rather than sent half-filled.
    $probePortStr = if ($PSBoundParameters.ContainsKey('ProbePort')) { [string]$ProbePort } else { '' }
    $probeIntervalStr = if ($PSBoundParameters.ContainsKey('ProbeInterval')) { [string]$ProbeInterval } else { '' }
    $responseTimeOutStr = if ($PSBoundParameters.ContainsKey('ResponseTimeOut')) { [string]$ResponseTimeOut } else { '' }
    $deactivateHostAfterStr = if ($PSBoundParameters.ContainsKey('DeactivateHostAfter')) { [string]$DeactivateHostAfter } else { '' }

    $advancedXml = ConvertTo-SfosNATRuleAdvancedXml -Name $Name `
        -OriginalSourceNetworks $OriginalSourceNetworks `
        -OriginalDestinationNetworks $OriginalDestinationNetworks `
        -OriginalServices $OriginalServices `
        -NATMethod $NATMethod `
        -HealthCheck $HealthCheck `
        -ProbeMethod $ProbeMethod `
        -ProbePort $probePortStr `
        -ProbeInterval $probeIntervalStr `
        -ResponseTimeOut $responseTimeOutStr `
        -DeactivateHostAfter $deactivateHostAfterStr `
        -InterfaceNATPolicyList $InterfaceNATPolicyList

    $inner = @"
<Set operation="add">
  <NATRule>
    <Name>$nameEsc</Name>
    <Description>$descEsc</Description>
    <IPFamily>$IPFamily</IPFamily>
    <Status>$Status</Status>
    <Position>$Position</Position>
    $afterXml
    $beforeXml
    $linkedXml
    <TranslatedSource>$translatedSourceEsc</TranslatedSource>
    <TranslatedDestination>$translatedDestinationEsc</TranslatedDestination>
    <TranslatedService>$translatedServiceEsc</TranslatedService>
    $inboundXml
    $outboundXml
    <OverrideInterfaceNATPolicy>$OverrideInterfaceNATPolicy</OverrideInterfaceNATPolicy>
    $advancedXml
  </NATRule>
</Set>
"@

    if (-not $PSCmdlet.ShouldProcess("NATRule '$($Name)' on $($params.Firewall)", 'Create')) {
        return
    }

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Error creating NATRule object '$Name': $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'NATRule' -Action 'create' -Target $Name

    if ($CreateLoopbackRule) {
        $loopbackName = "Loopback_NAT_$Name"
        if ($loopbackName.Length -gt 50) {
            $loopbackName = $loopbackName.Substring(0, 50)
        }
        $loopbackNameEsc = ConvertTo-SfosXmlEscaped -Text $loopbackName
        $loopbackDescEsc = ConvertTo-SfosXmlEscaped -Text "Loopback rule for NAT rule $Name."

        $loopbackInner = @"
<Set operation="add">
  <NATRule>
    <Name>$loopbackNameEsc</Name>
    <Description>$loopbackDescEsc</Description>
    <IPFamily>$IPFamily</IPFamily>
    <Status>$Status</Status>
    <Position>Bottom</Position>
    $linkedXml
    <TranslatedSource>MASQ</TranslatedSource>
    <TranslatedDestination>$translatedDestinationEsc</TranslatedDestination>
    <TranslatedService>$translatedServiceEsc</TranslatedService>
    $outboundXml
    <OverrideInterfaceNATPolicy>$OverrideInterfaceNATPolicy</OverrideInterfaceNATPolicy>
    $advancedXml
  </NATRule>
</Set>
"@

        if ($PSCmdlet.ShouldProcess("NATRule '$loopbackName' on $($params.Firewall)", 'Create')) {
            try {
                $response = Invoke-SfosApi -Firewall $params.Firewall `
                    -Port $params.Port `
                    -Username $params.Username `
                    -Password $params.Password `
                    -InnerXml $loopbackInner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
            }
            catch {
                throw "NATRule '$Name' was created, but creating its loopback rule '$loopbackName' failed: $($_.Exception.Message)"
            }

            $XmlResponse = [xml]$response.Content
            try {
                Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'NATRule' -Action 'create' -Target $loopbackName
            }
            catch {
                throw "NATRule '$Name' was created, but creating its loopback rule '$loopbackName' failed: $($_.Exception.Message)"
            }
        }
    }

    if ($CreateReflexiveRule) {
        $reflexiveName = "Reflexive_NAT_$Name"
        if ($reflexiveName.Length -gt 50) {
            $reflexiveName = $reflexiveName.Substring(0, 50)
        }
        $reflexiveNameEsc = ConvertTo-SfosXmlEscaped -Text $reflexiveName
        $reflexiveDescEsc = ConvertTo-SfosXmlEscaped -Text "Reflexive rule for NAT rule $Name."

        $reflexiveOutboundXml = ''
        if ($InboundInterfaces) {
            $interfaceXml = ''
            foreach ($interfaceName in $InboundInterfaces) {
                if (-not $interfaceName) {
                    continue
                }
                $interfaceXml += "<Interface>$(ConvertTo-SfosXmlEscaped -Text $interfaceName)</Interface>"
            }
            $reflexiveOutboundXml = "<OutboundInterfaces>$interfaceXml</OutboundInterfaces>"
        }

        $reflexiveAdvancedXml = ConvertTo-SfosNATRuleAdvancedXml -Name $reflexiveName `
            -OriginalSourceNetworks @($TranslatedDestination) `
            -OriginalDestinationNetworks $OriginalDestinationNetworks `
            -OriginalServices $OriginalServices `
            -NATMethod $NATMethod `
            -HealthCheck $HealthCheck `
            -ProbeMethod $ProbeMethod `
            -ProbePort $probePortStr `
            -ProbeInterval $probeIntervalStr `
            -ResponseTimeOut $responseTimeOutStr `
            -DeactivateHostAfter $deactivateHostAfterStr `
            -InterfaceNATPolicyList $InterfaceNATPolicyList

        $reflexiveInner = @"
<Set operation="add">
  <NATRule>
    <Name>$reflexiveNameEsc</Name>
    <Description>$reflexiveDescEsc</Description>
    <IPFamily>$IPFamily</IPFamily>
    <Status>$Status</Status>
    <Position>Bottom</Position>
    $linkedXml
    <TranslatedSource>MASQ</TranslatedSource>
    <TranslatedDestination>Original</TranslatedDestination>
    <TranslatedService>$translatedServiceEsc</TranslatedService>
    $inboundXml
    $reflexiveOutboundXml
    <OverrideInterfaceNATPolicy>$OverrideInterfaceNATPolicy</OverrideInterfaceNATPolicy>
    $reflexiveAdvancedXml
  </NATRule>
</Set>
"@

        if ($PSCmdlet.ShouldProcess("NATRule '$reflexiveName' on $($params.Firewall)", 'Create')) {
            try {
                $response = Invoke-SfosApi -Firewall $params.Firewall `
                    -Port $params.Port `
                    -Username $params.Username `
                    -Password $params.Password `
                    -InnerXml $reflexiveInner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
            }
            catch {
                throw "NATRule '$Name' was created, but creating its reflexive rule '$reflexiveName' failed: $($_.Exception.Message)"
            }

            $XmlResponse = [xml]$response.Content
            try {
                Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'NATRule' -Action 'create' -Target $reflexiveName
            }
            catch {
                throw "NATRule '$Name' was created, but creating its reflexive rule '$reflexiveName' failed: $($_.Exception.Message)"
            }
        }
    }
}

<#
        .SYNOPSIS
        Updates an existing NAT rule on a Sophos Firewall.

        .DESCRIPTION
        Updates an existing NAT rule. You can supply the target rule name directly or through
        the pipeline. It needs an open connection from Connect-SfosFirewall, or the
        connection parameters supplied directly, and an account with permission to change NAT
        rules.

        .PARAMETER Name
        Required. Name of the target rule. Accepts pipeline input.

        .PARAMETER Description
        Optional. New description text. If omitted, the existing description is kept.

        .PARAMETER IPFamily
        Optional. IP address family: IPv4 or IPv6. If omitted, the existing value is kept.

        .PARAMETER Status
        Optional. Whether the rule is enabled: Enable or Disable. If omitted, the existing
        value is kept.

        .PARAMETER Position
        Optional. Where the rule sits relative to the rule list: Top, Bottom, After or
        Before. If omitted, the existing position is kept.

        .PARAMETER After
        Optional. Name of the existing NAT rule after which this rule is inserted. Required
        when the effective -Position is After. If omitted, the existing value is kept.

        .PARAMETER Before
        Optional. Name of the existing NAT rule before which this rule is inserted. Required
        when the effective -Position is Before. If omitted, the existing value is kept.

        .PARAMETER LinkedFirewallrule
        Optional. Name of the firewall rule this NAT rule is linked to. If omitted, the
        existing value is kept.

        .PARAMETER TranslatedSource
        Optional. Translated source address: the keyword Original (no translation), the
        keyword MASQ (masquerade behind the outbound interface), or the name of an existing
        host object of type IPAddress or IPRange to translate to. If omitted, the existing
        value is kept.

        .PARAMETER TranslatedDestination
        Optional. Translated destination address: the keyword Original (no translation), or
        the name of an existing host object of type IPAddress, IPRange, IPList or FQDN to
        translate to. An object of type IPRange or IPList requires -NATMethod. If omitted,
        the existing value is kept.

        .PARAMETER TranslatedService
        Optional. Translated service: Original or the name of a service object. If omitted,
        the existing value is kept.

        .PARAMETER OverrideInterfaceNATPolicy
        Optional. Whether to override the interface-level NAT policy: Enable or Disable. If
        omitted, the existing value is kept.

        .PARAMETER InboundInterfaces
        Optional. Inbound interface names, replacing the whole list. If omitted, the existing
        value is kept.

        .PARAMETER OutboundInterfaces
        Optional. Outbound interface names, replacing the whole list. If omitted, the
        existing value is kept.

        .PARAMETER OriginalSourceNetworks
        Optional. Source network or host object names to match before translation, replacing
        the whole list. Pass an empty array to clear it back to Any. If omitted, the existing
        value is kept.

        .PARAMETER OriginalDestinationNetworks
        Optional. Destination network or host object names to match before translation,
        replacing the whole list. Pass an empty array to clear it back to Any. If omitted, the
        existing value is kept.

        .PARAMETER OriginalServices
        Optional. Service object names to match before translation, replacing the whole list.
        Pass an empty array to clear it back to Any. If omitted, the existing value is kept.

        .PARAMETER NATMethod
        Optional. Load-balancing method across a translated address range or list:
        Round-robin, First_alive, Random, StickyIP or OnetoOne. If omitted, the existing value
        is kept. Required by the firewall when the effective -TranslatedDestination is IPRange
        or IPList; without it the update fails. Sending it for any other
        -TranslatedDestination is accepted but silently discarded by the firewall.

        .PARAMETER HealthCheck
        Optional. Whether load-balancing health checks are enabled: Enable or Disable. If
        omitted, the existing value is kept.

        .PARAMETER ProbeMethod
        Optional. Health check probe protocol: TCP or ICMP. Maps to the LoadBalance/ProbeMethod
        API field. If omitted, the existing value is kept.

        .PARAMETER ProbePort
        Optional. Health check probe TCP port, 1 to 65535. Maps to the LoadBalance/Port API
        field; the parameter is not named -Port to avoid colliding with the connection
        parameter of the same name. If omitted, the existing value is kept.

        .PARAMETER ProbeInterval
        Optional. Seconds between health check probes, 5 to 65535. Maps to the
        LoadBalance/ProbeInterval API field. If omitted, the existing value is kept.

        .PARAMETER ResponseTimeOut
        Optional. Seconds to wait for a health check response, 1 to 10. Maps to the
        LoadBalance/ResponseTimeOut API field. If omitted, the existing value is kept.

        .PARAMETER DeactivateHostAfter
        Optional. Number of failed probes before a host is deactivated, 1 to 10. Maps to the
        LoadBalance/DeactivateHostAfter API field. If omitted, the existing value is kept.

        .PARAMETER InterfaceNATPolicyList
        Optional. Per-interface NAT overrides, replacing the whole list. Each entry is a
        PSCustomObject or Hashtable with Interface and TranslatedSource keys - the shape
        Get-SfosNATRule returns for this property. Only takes effect while
        -OverrideInterfaceNATPolicy is Enable. If omitted, the existing value is kept.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change NAT
        rules. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        System.Management.Automation.PSCustomObject. Objects with a Name property, such as
        the output of Get-SfosNATRule, can be piped in.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .NOTES
        The firewall replaces the whole rule object on update; any field the request does not
        send is cleared. The cmdlet reads the current rule first and keeps whatever you do
        not explicitly pass, Position, After and Before included, so a one-field change never
        moves the rule in the evaluation order. To clear a field, pass it explicitly with an
        empty value.

        -TranslatedSource and -TranslatedDestination accept only the keywords documented
        above or the name of an existing host object; the cmdlet does not check against the
        firewall that a named object exists or is of the type -NATMethod assumes.

        A -TranslatedDestination of IPRange or IPList requires -NATMethod; the firewall
        answers 501 without it. -NATMethod is otherwise accepted but silently discarded.

        .EXAMPLE
        Set-SfosNATRule -Name "SNAT-LAN-to-WAN" -Description "Updated description" -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosNATRule -Name "SNAT-LAN-to-WAN" -Description "Updated description"

        Changes only the description; the position and every other field, including
        OriginalSourceNetworks, NATMethod and InterfaceNATPolicyList, are preserved. The
        cmdlet asks for confirmation before it writes.

        .EXAMPLE
        Get-SfosNATRule -NameLike "SNAT-LAN-to-WAN" | Set-SfosNATRule -Status Disable

        Disables the matching rules.

        .EXAMPLE
        Set-SfosNATRule -Name "DNAT-Range" -OriginalServices @()

        Clears the OriginalServices list back to Any, leaving every other field unchanged.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosNATRule
#>
function Set-SfosNATRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateLength(0, 255)]
        [string]$Description,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateSet('IPv4', 'IPv6')]
        [string]$IPFamily,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateSet('Enable', 'Disable')]
        [string]$Status,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateSet('Top', 'Bottom', 'After', 'Before')]
        [string]$Position,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string]$After,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string]$Before,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string]$LinkedFirewallrule,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$TranslatedSource,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$TranslatedDestination,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string]$TranslatedService,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateSet('Enable', 'Disable')]
        [string]$OverrideInterfaceNATPolicy,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string[]]$InboundInterfaces,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string[]]$OutboundInterfaces,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string[]]$OriginalSourceNetworks,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string[]]$OriginalDestinationNetworks,

        [Parameter(ValueFromPipelineByPropertyName)]
        [string[]]$OriginalServices,

        # No ValueFromPipelineByPropertyName: Get-SfosNATRule returns an empty string for a
        # rule that does not use load balancing, and ValidateSet rejects that on automatic
        # property binding, which would break a plain Get | Set pipeline for every such rule.
        [ValidateSet('Round-robin', 'First_alive', 'Random', 'StickyIP', 'OnetoOne')]
        [string]$NATMethod,

        [ValidateSet('Enable', 'Disable')]
        [string]$HealthCheck,

        [ValidateSet('TCP', 'ICMP')]
        [string]$ProbeMethod,

        [ValidateRange(1, 65535)]
        [int]$ProbePort,

        [ValidateRange(5, 65535)]
        [int]$ProbeInterval,

        [ValidateRange(1, 10)]
        [int]$ResponseTimeOut,

        [ValidateRange(1, 10)]
        [int]$DeactivateHostAfter,

        [Parameter(ValueFromPipelineByPropertyName)]
        [object[]]$InterfaceNATPolicyList,

        # Connection parameters (optional - use stored context if not provided)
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
        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        # SFOS replaces the whole entity on update - anything not sent is cleared on the
        # firewall, and that includes Position: a Set that only touches Description would
        # otherwise reset Position to whatever the firewall defaults an omitted field to,
        # silently reordering the rule.
        $existing = @(Get-SfosNATRule -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The NATRule object '$Name' was not found."
        }

        $targetDescription = if ($PSBoundParameters.ContainsKey('Description')) { $Description } else { [string]$existing[0].Description }
        $targetIPFamily = if ($PSBoundParameters.ContainsKey('IPFamily')) { $IPFamily } else { [string]$existing[0].IPFamily }
        $targetStatus = if ($PSBoundParameters.ContainsKey('Status')) { $Status } else { [string]$existing[0].Status }
        $targetPosition = if ($PSBoundParameters.ContainsKey('Position')) { $Position } else { [string]$existing[0].Position }
        $targetAfter = if ($PSBoundParameters.ContainsKey('After')) { $After } else { [string]$existing[0].After }
        $targetBefore = if ($PSBoundParameters.ContainsKey('Before')) { $Before } else { [string]$existing[0].Before }
        $targetLinked = if ($PSBoundParameters.ContainsKey('LinkedFirewallrule')) { $LinkedFirewallrule } else { [string]$existing[0].LinkedFirewallrule }
        $targetTranslatedSource = if ($PSBoundParameters.ContainsKey('TranslatedSource')) { $TranslatedSource } else { [string]$existing[0].TranslatedSource }
        $targetTranslatedDestination = if ($PSBoundParameters.ContainsKey('TranslatedDestination')) { $TranslatedDestination } else { [string]$existing[0].TranslatedDestination }
        $targetTranslatedService = if ($PSBoundParameters.ContainsKey('TranslatedService')) { $TranslatedService } else { [string]$existing[0].TranslatedService }
        $targetOverride = if ($PSBoundParameters.ContainsKey('OverrideInterfaceNATPolicy')) { $OverrideInterfaceNATPolicy } else { [string]$existing[0].OverrideInterfaceNATPolicy }
        # @() must wrap the whole if/else: a one-element array from a branch unrolls to a
        # scalar on assignment under PS 5.1.
        $targetInbound = @(if ($PSBoundParameters.ContainsKey('InboundInterfaces')) { $InboundInterfaces } else { $existing[0].InboundInterfaces })
        $targetOutbound = @(if ($PSBoundParameters.ContainsKey('OutboundInterfaces')) { $OutboundInterfaces } else { $existing[0].OutboundInterfaces })
        $targetOriginalSourceNetworks = @(if ($PSBoundParameters.ContainsKey('OriginalSourceNetworks')) { $OriginalSourceNetworks } else { $existing[0].OriginalSourceNetworks })
        $targetOriginalDestinationNetworks = @(if ($PSBoundParameters.ContainsKey('OriginalDestinationNetworks')) { $OriginalDestinationNetworks } else { $existing[0].OriginalDestinationNetworks })
        $targetOriginalServices = @(if ($PSBoundParameters.ContainsKey('OriginalServices')) { $OriginalServices } else { $existing[0].OriginalServices })
        $targetNATMethod = if ($PSBoundParameters.ContainsKey('NATMethod')) { $NATMethod } else { [string]$existing[0].NATMethod }
        $targetHealthCheck = if ($PSBoundParameters.ContainsKey('HealthCheck')) { $HealthCheck } else { [string]$existing[0].HealthCheck }
        $targetProbeMethod = if ($PSBoundParameters.ContainsKey('ProbeMethod')) { $ProbeMethod } else { [string]$existing[0].ProbeMethod }
        $targetProbePort = if ($PSBoundParameters.ContainsKey('ProbePort')) { [string]$ProbePort } else { [string]$existing[0].ProbePort }
        $targetProbeInterval = if ($PSBoundParameters.ContainsKey('ProbeInterval')) { [string]$ProbeInterval } else { [string]$existing[0].ProbeInterval }
        $targetResponseTimeOut = if ($PSBoundParameters.ContainsKey('ResponseTimeOut')) { [string]$ResponseTimeOut } else { [string]$existing[0].ResponseTimeOut }
        $targetDeactivateHostAfter = if ($PSBoundParameters.ContainsKey('DeactivateHostAfter')) { [string]$DeactivateHostAfter } else { [string]$existing[0].DeactivateHostAfter }
        $targetInterfaceNATPolicyList = @(if ($PSBoundParameters.ContainsKey('InterfaceNATPolicyList')) { $InterfaceNATPolicyList } else { $existing[0].InterfaceNATPolicyList })

        if ($targetPosition -eq 'After' -and -not $targetAfter) {
            throw "NATRule '$Name': Position 'After' requires -After to name the reference rule."
        }
        if ($targetPosition -eq 'Before' -and -not $targetBefore) {
            throw "NATRule '$Name': Position 'Before' requires -Before to name the reference rule."
        }

        $descEsc = ConvertTo-SfosXmlEscaped -Text $targetDescription
        $linkedEsc = ConvertTo-SfosXmlEscaped -Text $targetLinked
        $translatedSourceEsc = ConvertTo-SfosXmlEscaped -Text $targetTranslatedSource
        $translatedDestinationEsc = ConvertTo-SfosXmlEscaped -Text $targetTranslatedDestination
        $translatedServiceEsc = ConvertTo-SfosXmlEscaped -Text $targetTranslatedService

        $afterXml = ''
        if ($targetPosition -eq 'After') {
            $afterXml = "<After><Name>$(ConvertTo-SfosXmlEscaped -Text $targetAfter)</Name></After>"
        }
        $beforeXml = ''
        if ($targetPosition -eq 'Before') {
            $beforeXml = "<Before><Name>$(ConvertTo-SfosXmlEscaped -Text $targetBefore)</Name></Before>"
        }

        $linkedXml = ''
        if ($targetLinked) {
            $linkedXml = "<LinkedFirewallrule>$linkedEsc</LinkedFirewallrule>"
        }

        $inboundXml = ''
        if (@($targetInbound | Where-Object { $_ }).Count -gt 0) {
            $interfaceXml = ''
            foreach ($interfaceName in $targetInbound) {
                if (-not $interfaceName) {
                    continue
                }
                $interfaceXml += "<Interface>$(ConvertTo-SfosXmlEscaped -Text $interfaceName)</Interface>"
            }
            $inboundXml = "<InboundInterfaces>$interfaceXml</InboundInterfaces>"
        }

        $outboundXml = ''
        if (@($targetOutbound | Where-Object { $_ }).Count -gt 0) {
            $interfaceXml = ''
            foreach ($interfaceName in $targetOutbound) {
                if (-not $interfaceName) {
                    continue
                }
                $interfaceXml += "<Interface>$(ConvertTo-SfosXmlEscaped -Text $interfaceName)</Interface>"
            }
            $outboundXml = "<OutboundInterfaces>$interfaceXml</OutboundInterfaces>"
        }

        $advancedXml = ConvertTo-SfosNATRuleAdvancedXml -Name $Name `
            -OriginalSourceNetworks $targetOriginalSourceNetworks `
            -OriginalDestinationNetworks $targetOriginalDestinationNetworks `
            -OriginalServices $targetOriginalServices `
            -NATMethod $targetNATMethod `
            -HealthCheck $targetHealthCheck `
            -ProbeMethod $targetProbeMethod `
            -ProbePort $targetProbePort `
            -ProbeInterval $targetProbeInterval `
            -ResponseTimeOut $targetResponseTimeOut `
            -DeactivateHostAfter $targetDeactivateHostAfter `
            -InterfaceNATPolicyList $targetInterfaceNATPolicyList

        $inner = @"
<Set operation="update">
  <NATRule>
    <Name>$nameEsc</Name>
    <Description>$descEsc</Description>
    <IPFamily>$targetIPFamily</IPFamily>
    <Status>$targetStatus</Status>
    <Position>$targetPosition</Position>
    $afterXml
    $beforeXml
    $linkedXml
    <TranslatedSource>$translatedSourceEsc</TranslatedSource>
    <TranslatedDestination>$translatedDestinationEsc</TranslatedDestination>
    <TranslatedService>$translatedServiceEsc</TranslatedService>
    $inboundXml
    $outboundXml
    <OverrideInterfaceNATPolicy>$targetOverride</OverrideInterfaceNATPolicy>
    $advancedXml
  </NATRule>
</Set>
"@

        if (-not $PSCmdlet.ShouldProcess("NATRule '$($Name)' on $($params.Firewall)", 'Edit')) {
            return
        }

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Error updating NATRule object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'NATRule' -Action 'edit' -Target $Name
    }
    end {
    }
}

<#
        .SYNOPSIS
        Removes a NAT rule from a Sophos Firewall.

        .DESCRIPTION
        Deletes a NAT rule by name. It needs an open connection from Connect-SfosFirewall, or
        the connection parameters supplied directly, and an account with permission to change
        NAT rules.

        .PARAMETER Name
        Required. Name of the target rule. Accepts pipeline input.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change NAT
        rules. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        System.Management.Automation.PSCustomObject. Objects with a Name property, such as
        the output of Get-SfosNATRule, can be piped in.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        removal.

        .EXAMPLE
        Remove-SfosNATRule -Name "SNAT-LAN-to-WAN" -WhatIf

        Shows what the call would remove without sending it to the firewall.

        .EXAMPLE
        Get-SfosNATRule -NameLike "SNAT-LAN-to-WAN" | Remove-SfosNATRule

        Removes the rules whose name contains 'SNAT-LAN-to-WAN'. The cmdlet asks for
        confirmation before it writes.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosNATRule
#>
function Remove-SfosNATRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        # Connection parameters (optional - use stored context if not provided)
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
        if (-not $PSCmdlet.ShouldProcess("NATRule '$Name' on $($params.Firewall)", 'Remove')) {
            return
        }

        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $inner = @"
<Remove>
  <NATRule>
    <Name>$nameEsc</Name>
  </NATRule>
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
            throw "Error removing NATRule object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'NATRule' -Action 'remove' -Target $Name
    }
    end {
    }
}

#endregion


#region SSLTLSInspectionRule

<#
.SYNOPSIS
    Builds the wrapper/item XML for a repeatable simple-value list inside a
    SSLTLSInspectionRule entity. Internal helper, not exported.

.DESCRIPTION
    Builds one repeatable list field of a SSLTLSInspectionRule entity: SourceZones/Zone,
    SourceNetworks/Network, Identity/Members, DestinationZones/Zone,
    DestinationNetworks/Network and Services/Service all share this wrapper-and-item shape.
    Every value is escaped here. An empty or absent -Value still returns the empty wrapper
    element, because the firewall replaces the whole entity on update, and an absent wrapper
    is how a field gets cleared, not how it is left unchanged.

.PARAMETER WrapperTag
    Name of the outer element, e.g. 'SourceZones'.

.PARAMETER ItemTag
    Name of the repeated inner element, e.g. 'Zone'.

.PARAMETER Value
    Zero or more string values to place inside the wrapper.
#>
function ConvertTo-SfosSSLTLSInspectionRuleXmlList {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$WrapperTag,

        [Parameter(Mandatory)]
        [string]$ItemTag,

        [string[]]$Value
    )

    $itemsXml = ''
    foreach ($item in @($Value)) {
        if (-not $item) {
            continue
        }
        $itemEsc = ConvertTo-SfosXmlEscaped -Text $item
        $itemsXml += "<$ItemTag>$itemEsc</$ItemTag>"
    }

    return "<$WrapperTag>$itemsXml</$WrapperTag>"
}

<#
.SYNOPSIS
    Builds the <Websites> XML for a SSLTLSInspectionRule entity. Internal helper, not exported.

.DESCRIPTION
    Builds the Websites field of a SSLTLSInspectionRule entity. Websites wraps zero or more
    Activity elements, each an object reference with Name and Type, where Type is Web
    Category or URL Group. Every value is escaped here.

.PARAMETER Website
    Zero or more objects with Name and Type properties, as returned by
    Get-SfosSSLTLSInspectionRule in its Website property.
#>
function ConvertTo-SfosSSLTLSInspectionRuleWebsitesXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [PSCustomObject[]]$Website
    )

    $activityXml = ''
    foreach ($site in @($Website)) {
        if (-not $site) {
            continue
        }
        $nameEsc = ConvertTo-SfosXmlEscaped -Text ([string]$site.Name)
        $typeEsc = ConvertTo-SfosXmlEscaped -Text ([string]$site.Type)
        $activityXml += "<Activity><Name>$nameEsc</Name><Type>$typeEsc</Type></Activity>"
    }

    return "<Websites>$activityXml</Websites>"
}

<#
.SYNOPSIS
    Builds the <Set> inner XML for a SSLTLSInspectionRule entity. Internal helper, not exported.

.DESCRIPTION
    Builds the complete Set request body for a SSLTLSInspectionRule entity, so New- and
    Set-SfosSSLTLSInspectionRule send an identical, complete entity body. Takes a fully
    resolved rule object with the same property shape Get-SfosSSLTLSInspectionRule returns,
    and escapes every value.

    The firewall replaces the whole entity on an update: any element this function does not
    emit is cleared. The caller merges in every field it wants preserved before calling this
    function; nothing is read back here.

    IsDefault is never emitted. It is read-only, and the firewall's built-in default rule
    must never be reconstructed or altered through this path; New-SfosSSLTLSInspectionRule
    and Set-SfosSSLTLSInspectionRule guard against touching it separately.

.PARAMETER Operation
    add or update, passed straight to the Set operation attribute.

.PARAMETER Rule
    Fully resolved rule object with Name, Description, Enable, LogConnections, SourceZones,
    SourceNetworks, Identity, DestinationZones, DestinationNetworks, Services, Website,
    DecryptAction and DecryptionProfile properties.

.PARAMETER Position
    Top or Bottom. Only meaningful on add; Set-SfosSSLTLSInspectionRule never supplies it.
    Omitted entirely when not given, so the firewall's own default position applies.
#>
function ConvertTo-SfosSSLTLSInspectionRuleEntityXml {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('add', 'update')]
        [string]$Operation,

        [Parameter(Mandatory)]
        [PSCustomObject]$Rule,

        [ValidateSet('Top', 'Bottom')]
        [string]$Position
    )

    $nameEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Name)
    $descEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Description)
    $enableEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.Enable)
    $logEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.LogConnections)
    $decryptActionEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.DecryptAction)
    $decryptProfileEsc = ConvertTo-SfosXmlEscaped -Text ([string]$Rule.DecryptionProfile)

    $positionXml = ''
    if ($Position) {
        $positionXml = "<Position>$(ConvertTo-SfosXmlEscaped -Text $Position)</Position>"
    }

    $sourceZonesXml = ConvertTo-SfosSSLTLSInspectionRuleXmlList -WrapperTag 'SourceZones' -ItemTag 'Zone' -Value $Rule.SourceZones
    $sourceNetworksXml = ConvertTo-SfosSSLTLSInspectionRuleXmlList -WrapperTag 'SourceNetworks' -ItemTag 'Network' -Value $Rule.SourceNetworks
    $identityXml = ConvertTo-SfosSSLTLSInspectionRuleXmlList -WrapperTag 'Identity' -ItemTag 'Members' -Value $Rule.Identity
    $destZonesXml = ConvertTo-SfosSSLTLSInspectionRuleXmlList -WrapperTag 'DestinationZones' -ItemTag 'Zone' -Value $Rule.DestinationZones
    $destNetworksXml = ConvertTo-SfosSSLTLSInspectionRuleXmlList -WrapperTag 'DestinationNetworks' -ItemTag 'Network' -Value $Rule.DestinationNetworks
    $servicesXml = ConvertTo-SfosSSLTLSInspectionRuleXmlList -WrapperTag 'Services' -ItemTag 'Service' -Value $Rule.Services
    $websitesXml = ConvertTo-SfosSSLTLSInspectionRuleWebsitesXml -Website $Rule.Website

    return @"
<Set operation="$Operation">
  <SSLTLSInspectionRule>
    <Name>$nameEsc</Name>
    <Description>$descEsc</Description>
    <Enable>$enableEsc</Enable>
    <LogConnections>$logEsc</LogConnections>
    $positionXml
    $sourceZonesXml
    $sourceNetworksXml
    $identityXml
    $destZonesXml
    $destNetworksXml
    $servicesXml
    $websitesXml
    <DecryptAction>$decryptActionEsc</DecryptAction>
    <DecryptionProfile>$decryptProfileEsc</DecryptionProfile>
  </SSLTLSInspectionRule>
</Set>
"@
}

<#
        .SYNOPSIS
        Retrieves SSL/TLS inspection rules from a Sophos Firewall.

        .DESCRIPTION
        Returns the SSL/TLS inspection rules defined on the firewall. Use this cmdlet to
        review the existing rules or to feed them into another cmdlet through the pipeline.
        It only reads; nothing on the firewall changes. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly.

        .PARAMETER NameLike
        Optional. Returns only rules whose name contains the given text anywhere. This is a
        substring match, not a wildcard pattern. If omitted, the name is not used to filter.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs read permission for SSL/TLS
        inspection rules. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER AsXml
        Optional. Returns the raw XML elements sent by the firewall instead of PowerShell
        objects.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object per rule, with the properties
        Name, IsDefault, Description, Enable, LogConnections, SourceZones, SourceNetworks,
        Identity, DestinationZones, DestinationNetworks, Services, Website (an array of
        objects with Name and Type), DecryptAction and DecryptionProfile. Returns
        System.Xml.XmlElement when -AsXml is used, and an empty array when no rule matches.

        .NOTES
        The firewall's built-in rule ('Exclusions by website or category') is returned like
        any other rule, with IsDefault set to Yes. Check IsDefault before scripting bulk
        changes; New-, Set- and Remove-SfosSSLTLSInspectionRule refuse to modify or remove it.

        Every returned rule carries the shape Set-SfosSSLTLSInspectionRule expects for its
        list parameters, so a rule read back from this cmdlet can be piped straight into
        Set-SfosSSLTLSInspectionRule.

        .EXAMPLE
        Get-SfosSSLTLSInspectionRule

        Lists every SSL/TLS inspection rule on the firewall of the current connection.

        .EXAMPLE
        Get-SfosSSLTLSInspectionRule -NameLike "Bypass"

        Lists the rules whose name contains 'Bypass'.

        .EXAMPLE
        Get-SfosSSLTLSInspectionRule -NameLike "Bypass-Banking" -AsXml

        Returns the raw XML of the matching rules, for example to check a field the standard
        output does not contain.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        New-SfosSSLTLSInspectionRule

        .LINK
        Set-SfosSSLTLSInspectionRule
#>
function Get-SfosSSLTLSInspectionRule {
    [CmdletBinding()]
    param(
        # Functional parameters
        [string]$NameLike,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        # Output parameters
        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    # Server-side pre-filter. SFOS evaluates only the first <key> of the first <Filter>;
    # additional keys and blocks are silently dropped, so the filter is applied again
    # client-side below.
    $filterXml = ''
    if ($NameLike) {
        $nameLikeEsc = ConvertTo-SfosXmlEscaped -Text $NameLike
        $filterXml = ('<Filter><key name="Name" criteria="like">{0}</key></Filter>' -f $nameLikeEsc)
    }

    $inner = @"
<Get>
  <SSLTLSInspectionRule>
    $filterXml
  </SSLTLSInspectionRule>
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
        throw "Error retrieving SSLTLSInspectionRule objects: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content

    # Without this check a firewall-side error - missing permission, invalid filter, server
    # error - would be read as an empty result instead of being reported. This also affects
    # Set-/Remove-SfosSSLTLSInspectionRule, which call back into this function to read the
    # current object before writing.
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'SSLTLSInspectionRule' -Action 'get'

    $nodes = Select-Xml -Xml $XmlResponse -XPath '/Response/SSLTLSInspectionRule[Name]' | ForEach-Object -Process {
        $_.Node
    }

    # Client-side filtering. Only the first <key> of the first <Filter> is evaluated by
    # SFOS, and unsupported keys are ignored altogether, so the filter is re-applied here.
    if ($NameLike) {
        $nodes = @($nodes | Where-Object -FilterScript { $_.Name -like "*$NameLike*" })
    }

    if ($AsXml) {
        return @($nodes)
    }

    $ruleObjects = foreach ($node in @($nodes)) {
        # A rule with no website references has no <Websites> element at all, so
        # $node.Websites is $null. Without the -FilterScript below, @($null.Activity) is a
        # one-element array containing $null, not an empty array.
        $websites = foreach ($activityNode in @($node.Websites.Activity | Where-Object -FilterScript { $_ })) {
            [PSCustomObject]@{
                Name = [string]$activityNode.Name
                Type = [string]$activityNode.Type
            }
        }

        [PSCustomObject]@{
            Name                = [string]$node.Name
            IsDefault           = [string]$node.IsDefault
            Description         = [string]$node.Description
            Enable              = [string]$node.Enable
            LogConnections      = [string]$node.LogConnections
            SourceZones         = [string[]]@($node.SourceZones | Select-Object -ExpandProperty Zone -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            SourceNetworks      = [string[]]@($node.SourceNetworks | Select-Object -ExpandProperty Network -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            Identity            = [string[]]@($node.Identity | Select-Object -ExpandProperty Members -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            DestinationZones    = [string[]]@($node.DestinationZones | Select-Object -ExpandProperty Zone -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            DestinationNetworks = [string[]]@($node.DestinationNetworks | Select-Object -ExpandProperty Network -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            Services            = [string[]]@($node.Services | Select-Object -ExpandProperty Service -ErrorAction SilentlyContinue | Where-Object -FilterScript { $_ })
            # Same $null-when-empty foreach quirk as above, guarded the same way.
            Website             = @($websites | Where-Object -FilterScript { $_ })
            DecryptAction       = [string]$node.DecryptAction
            DecryptionProfile   = [string]$node.DecryptionProfile
        }
    }

    return @($ruleObjects)
}

<#
        .SYNOPSIS
        Creates a new SSL/TLS inspection rule on a Sophos Firewall.

        .DESCRIPTION
        Creates a rule that controls whether matching HTTPS traffic is decrypted, exempted or
        denied by the SSL/TLS inspection engine. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with permission to change SSL/TLS inspection rules.

        .PARAMETER Name
        Required. Name of the rule. 1 to 60 characters, no commas.

        .PARAMETER Enable
        Required. Whether the rule is active: Yes, No, t or f.

        .PARAMETER Description
        Optional. Free-text description of the rule. Up to 255 characters.

        .PARAMETER LogConnections
        Optional. Whether to log matching connections to the SSL log: Enable, Disable, t or
        f. If omitted, the firewall applies its own default.

        .PARAMETER Position
        Optional. Where to place the new rule in the rule list: Top or Bottom. If omitted,
        the firewall defaults to Bottom.

        .PARAMETER DecryptAction
        Optional. Action for traffic matching the rule: Decrypt, Do not decrypt or Deny. If
        omitted, the firewall applies its own default.

        .PARAMETER DecryptionProfile
        Optional. Name of the associated decryption profile. If omitted, the firewall applies
        its own default, or none for a Do not decrypt or Deny rule.

        .PARAMETER SourceZones
        Optional. Source zone names. If omitted, the firewall applies its own default.

        .PARAMETER SourceNetworks
        Optional. Source network, host or group names. If omitted, the firewall applies its
        own default.

        .PARAMETER Identity
        Optional. Source users or groups the rule applies to. If omitted, the firewall
        applies its own default.

        .PARAMETER DestinationZones
        Optional. Destination zone names. If omitted, the firewall applies its own default.

        .PARAMETER DestinationNetworks
        Optional. Destination network, host or group names. If omitted, the firewall applies
        its own default.

        .PARAMETER Services
        Optional. Service names. If omitted, the firewall applies its own default.

        .PARAMETER Website
        Optional. Website or category references the rule applies to, each an object with
        Name and Type properties, Type being Web Category or URL Group. If omitted, the
        firewall applies its own default.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change
        SSL/TLS inspection rules. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        create.

        .NOTES
        -Enable has no default and must be supplied explicitly on every call, because it
        controls whether the rule is live on the firewall.

        Creating a rule through this cmdlet is rejected by the firewall for every combination
        of fields tried; create the rule in the web admin console instead. Once a rule
        exists, Get-, Set- and Remove-SfosSSLTLSInspectionRule work against it normally.

        .EXAMPLE
        $website = [PSCustomObject]@{ Name = 'Banking'; Type = 'Web Category' }
        New-SfosSSLTLSInspectionRule -Name "Bypass-Banking" -Enable No -DecryptAction "Do not decrypt" -Website $website -WhatIf

        Shows what the call would create without sending it to the firewall.

        .EXAMPLE
        $website = [PSCustomObject]@{ Name = 'Banking'; Type = 'Web Category' }
        New-SfosSSLTLSInspectionRule -Name "Bypass-Banking" -Enable No -DecryptAction "Do not decrypt" -Website $website

        Creates a disabled rule that exempts a web category from decryption. The cmdlet asks
        for confirmation before it writes.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosSSLTLSInspectionRule
#>
function New-SfosSSLTLSInspectionRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateSet('Yes', 'No', 't', 'f')]
        [string]$Enable,

        [ValidateLength(0, 255)]
        [string]$Description,

        [ValidateSet('Enable', 'Disable', 't', 'f')]
        [string]$LogConnections,

        [ValidateSet('Top', 'Bottom')]
        [string]$Position,

        [ValidateSet('Decrypt', 'Do not decrypt', 'Deny')]
        [string]$DecryptAction,

        [string]$DecryptionProfile,

        [string[]]$SourceZones,
        [string[]]$SourceNetworks,
        [string[]]$Identity,
        [string[]]$DestinationZones,
        [string[]]$DestinationNetworks,
        [string[]]$Services,
        [PSCustomObject[]]$Website,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    foreach ($site in @($Website)) {
        if ($site -and ([string]$site.Type) -notin @('Web Category', 'URL Group')) {
            throw "SSLTLSInspectionRule '$Name': -Website entry Type must be 'Web Category' or 'URL Group', got '$($site.Type)'."
        }
    }

    $ruleObject = [PSCustomObject]@{
        Name                = $Name
        Description         = $Description
        Enable              = $Enable
        LogConnections      = $LogConnections
        SourceZones         = $SourceZones
        SourceNetworks      = $SourceNetworks
        Identity            = $Identity
        DestinationZones    = $DestinationZones
        DestinationNetworks = $DestinationNetworks
        Services            = $Services
        Website             = $Website
        DecryptAction       = $DecryptAction
        DecryptionProfile   = $DecryptionProfile
    }

    # -Position only when the caller bound it: passing an unbound $Position forwards "",
    # which violates the helper's ValidateSet('Top','Bottom') and crashes client-side
    # before any API call.
    $builderArgs = @{ Operation = 'add'; Rule = $ruleObject }
    if ($PSBoundParameters.ContainsKey('Position')) { $builderArgs['Position'] = $Position }
    $inner = ConvertTo-SfosSSLTLSInspectionRuleEntityXml @builderArgs

    if (-not $PSCmdlet.ShouldProcess("SSLTLSInspectionRule '$Name' on $($params.Firewall)", 'Create')) {
        return
    }

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Error creating SSLTLSInspectionRule object '$Name': $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'SSLTLSInspectionRule' -Action 'create' -Target $Name
}

<#
        .SYNOPSIS
        Updates an existing SSL/TLS inspection rule on a Sophos Firewall.

        .DESCRIPTION
        Updates an existing SSL/TLS inspection rule. You can supply the target rule name
        directly or through the pipeline. This cmdlet does not reposition rules. It needs an
        open connection from Connect-SfosFirewall, or the connection parameters supplied
        directly, and an account with permission to change SSL/TLS inspection rules.

        .PARAMETER Name
        Required. Name of the target rule. Accepts pipeline input.

        .PARAMETER Description
        Optional. New description text. Up to 255 characters. If omitted, the current value
        is kept.

        .PARAMETER Enable
        Optional. Whether the rule is active: Yes, No, t or f. If omitted, the current value
        is kept.

        .PARAMETER LogConnections
        Optional. Whether to log matching connections: Enable, Disable, t or f. If omitted,
        the current value is kept.

        .PARAMETER DecryptAction
        Optional. Action for matching traffic: Decrypt, Do not decrypt or Deny. If omitted,
        the current value is kept.

        .PARAMETER DecryptionProfile
        Optional. Name of the associated decryption profile. If omitted, the current value is
        kept.

        .PARAMETER SourceZones
        Optional. Source zone names, replacing the whole list. If omitted, the current list
        is kept.

        .PARAMETER SourceNetworks
        Optional. Source network, host or group names, replacing the whole list. If omitted,
        the current list is kept.

        .PARAMETER Identity
        Optional. Source users or groups, replacing the whole list. If omitted, the current
        list is kept.

        .PARAMETER DestinationZones
        Optional. Destination zone names, replacing the whole list. If omitted, the current
        list is kept.

        .PARAMETER DestinationNetworks
        Optional. Destination network, host or group names, replacing the whole list. If
        omitted, the current list is kept.

        .PARAMETER Services
        Optional. Service names, replacing the whole list. If omitted, the current list is
        kept.

        .PARAMETER Website
        Optional. Website or category references, replacing the whole list, each an object
        with Name and Type properties, Type being Web Category or URL Group. If omitted, the
        current list is kept.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change
        SSL/TLS inspection rules. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        System.Management.Automation.PSCustomObject. Objects with a Name property, such as
        the output of Get-SfosSSLTLSInspectionRule, can be piped in.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .NOTES
        The firewall replaces the whole rule on update; any field the request does not send
        is cleared. The cmdlet reads the current rule first and keeps whatever you do not
        explicitly pass. The list parameters (SourceZones, SourceNetworks, Identity,
        DestinationZones, DestinationNetworks, Services, Website) are wholesale replacements
        when supplied, not merges; to add one entry to an existing list, pass the full
        desired list.

        The firewall's built-in rule ('Exclusions by website or category', IsDefault Yes) is
        refused by this cmdlet, because it is the only built-in TLS bypass rule and an
        accidental change to it is not recoverable through this module.

        .EXAMPLE
        Set-SfosSSLTLSInspectionRule -Name "Bypass-Banking" -DecryptionProfile "Maximum compatibility" -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosSSLTLSInspectionRule -Name "Bypass-Banking" -DecryptionProfile "Maximum compatibility"

        Changes only the decryption profile, leaving every other field untouched. The cmdlet
        asks for confirmation before it writes.

        .EXAMPLE
        Get-SfosSSLTLSInspectionRule -NameLike "Bypass-Banking" | Set-SfosSSLTLSInspectionRule -Enable No

        Disables the matching rules.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosSSLTLSInspectionRule
#>
function Set-SfosSSLTLSInspectionRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        [Parameter(ValueFromPipelineByPropertyName)]
        [ValidateLength(0, 255)]
        [string]$Description,

        [ValidateSet('Yes', 'No', 't', 'f')]
        [string]$Enable,

        [ValidateSet('Enable', 'Disable', 't', 'f')]
        [string]$LogConnections,

        [ValidateSet('Decrypt', 'Do not decrypt', 'Deny')]
        [string]$DecryptAction,

        [string]$DecryptionProfile,

        [string[]]$SourceZones,
        [string[]]$SourceNetworks,
        [string[]]$Identity,
        [string[]]$DestinationZones,
        [string[]]$DestinationNetworks,
        [string[]]$Services,
        [PSCustomObject[]]$Website,

        # Connection parameters (optional - use stored context if not provided)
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
        $existing = @(Get-SfosSSLTLSInspectionRule -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The SSLTLSInspectionRule object '$Name' was not found."
        }

        if ($existing[0].IsDefault -match '^yes$') {
            throw "SSLTLSInspectionRule '$Name' is a default rule (IsDefault=$($existing[0].IsDefault)) and is protected from modification by this cmdlet."
        }

        if ($PSBoundParameters.ContainsKey('Website')) {
            foreach ($site in @($Website)) {
                if ($site -and ([string]$site.Type) -notin @('Web Category', 'URL Group')) {
                    throw "SSLTLSInspectionRule '$Name': -Website entry Type must be 'Web Category' or 'URL Group', got '$($site.Type)'."
                }
            }
        }

        $targetRule = $existing[0].PSObject.Copy()

        if ($PSBoundParameters.ContainsKey('Description')) {
            $targetRule.Description = $Description
        }
        if ($PSBoundParameters.ContainsKey('Enable')) {
            $targetRule.Enable = $Enable
        }
        if ($PSBoundParameters.ContainsKey('LogConnections')) {
            $targetRule.LogConnections = $LogConnections
        }
        if ($PSBoundParameters.ContainsKey('DecryptAction')) {
            $targetRule.DecryptAction = $DecryptAction
        }
        if ($PSBoundParameters.ContainsKey('DecryptionProfile')) {
            $targetRule.DecryptionProfile = $DecryptionProfile
        }
        if ($PSBoundParameters.ContainsKey('SourceZones')) {
            $targetRule.SourceZones = @($SourceZones)
        }
        if ($PSBoundParameters.ContainsKey('SourceNetworks')) {
            $targetRule.SourceNetworks = @($SourceNetworks)
        }
        if ($PSBoundParameters.ContainsKey('Identity')) {
            $targetRule.Identity = @($Identity)
        }
        if ($PSBoundParameters.ContainsKey('DestinationZones')) {
            $targetRule.DestinationZones = @($DestinationZones)
        }
        if ($PSBoundParameters.ContainsKey('DestinationNetworks')) {
            $targetRule.DestinationNetworks = @($DestinationNetworks)
        }
        if ($PSBoundParameters.ContainsKey('Services')) {
            $targetRule.Services = @($Services)
        }
        if ($PSBoundParameters.ContainsKey('Website')) {
            $targetRule.Website = @($Website)
        }

        $inner = ConvertTo-SfosSSLTLSInspectionRuleEntityXml -Operation 'update' -Rule $targetRule

        if (-not $PSCmdlet.ShouldProcess("SSLTLSInspectionRule '$Name' on $($params.Firewall)", 'Update')) {
            return
        }

        try {
            $response = Invoke-SfosApi -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
        }
        catch {
            throw "Error updating SSLTLSInspectionRule object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'SSLTLSInspectionRule' -Action 'update' -Target $Name
    }
    end {
    }
}

<#
        .SYNOPSIS
        Removes an SSL/TLS inspection rule from a Sophos Firewall.

        .DESCRIPTION
        Deletes an SSL/TLS inspection rule by name. It needs an open connection from
        Connect-SfosFirewall, or the connection parameters supplied directly, and an account
        with permission to change SSL/TLS inspection rules. The cmdlet reads the rule before
        deleting it, so an attempt on a rule that does not exist fails with a clear "was not
        found" instead of a firewall error code.

        .PARAMETER Name
        Required. Name of the target rule. Accepts pipeline input.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change
        SSL/TLS inspection rules. If omitted, the value from the current connection is used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        System.Management.Automation.PSCustomObject. Objects with a Name property, such as
        the output of Get-SfosSSLTLSInspectionRule, can be piped in.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        removal.

        .NOTES
        The cmdlet refuses to remove the firewall's built-in rule ('Exclusions by website or
        category', IsDefault Yes), because it is the only built-in TLS bypass rule and cannot
        be restored if removed by mistake.

        .EXAMPLE
        Remove-SfosSSLTLSInspectionRule -Name "Bypass-Banking" -WhatIf

        Shows what the call would remove without sending it to the firewall.

        .EXAMPLE
        Get-SfosSSLTLSInspectionRule -NameLike "Bypass-Banking" | Remove-SfosSSLTLSInspectionRule

        Removes the rules whose name contains 'Bypass-Banking'. The cmdlet asks for
        confirmation before it writes.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosSSLTLSInspectionRule
#>
function Remove-SfosSSLTLSInspectionRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [ValidateLength(1, 60)]
        [ValidatePattern('^[^,]+$')]
        [string]$Name,

        # Connection parameters (optional - use stored context if not provided)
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
        $existing = @(Get-SfosSSLTLSInspectionRule -Firewall $params.Firewall `
                -Port $params.Port `
                -Username $params.Username `
                -Password $params.Password `
                -NameLike $Name `
                -SkipCertificateCheck:$params.SkipCertificateCheck |
                Where-Object -FilterScript { $_.Name -eq $Name })

        if ($existing.Count -eq 0) {
            throw "The SSLTLSInspectionRule object '$Name' was not found."
        }

        if ($existing[0].IsDefault -match '^yes$') {
            throw "SSLTLSInspectionRule '$Name' is a default rule (IsDefault=$($existing[0].IsDefault)) and is protected from removal by this cmdlet."
        }

        if (-not $PSCmdlet.ShouldProcess("SSLTLSInspectionRule '$Name' on $($params.Firewall)", 'Remove')) {
            return
        }

        $nameEsc = ConvertTo-SfosXmlEscaped -Text $Name

        $inner = @"
<Remove>
  <SSLTLSInspectionRule>
    <Name>$nameEsc</Name>
  </SSLTLSInspectionRule>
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
            throw "Error removing SSLTLSInspectionRule object '$Name': $($_.Exception.Message)"
        }

        $XmlResponse = [xml]$response.Content
        Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'SSLTLSInspectionRule' -Action 'remove' -Target $Name
    }
    end {
    }
}

#endregion

#region SSLTLSInspectionSettings

<#
        .SYNOPSIS
        Retrieves the SSL/TLS inspection settings from a Sophos Firewall.

        .DESCRIPTION
        Returns the device-wide SSL/TLS inspection settings: the CA certificates used for
        re-signing during decryption, the fallback actions for SSL 2.0/3.0, SSL compression
        and exceeded-connection cases, TLS 1.3 handling, and the on/off switches for the TLS
        engine and TLS inspection itself. There is exactly one instance of this object per
        firewall. The cmdlet only reads; nothing on the firewall is changed. It needs an open
        connection from Connect-SfosFirewall, or the connection parameters supplied directly.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs read permission for the
        SSL/TLS inspection settings. If omitted, the value from the current connection is
        used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .PARAMETER AsXml
        Optional. Returns the raw XML element sent by the firewall instead of a PowerShell
        object.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        System.Management.Automation.PSCustomObject. One object with the properties RSACA,
        ECCA, SSLv2SSLv3, SSLCompression, SSLConnectionsExceeded, TLS13Decryption,
        SSLTLSEngine and SSLTLSInspection. Returns System.Xml.XmlElement when -AsXml is used.

        .EXAMPLE
        Get-SfosSSLTLSInspectionSettings

        Returns the current SSL/TLS inspection settings of the firewall of the current
        connection.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Set-SfosSSLTLSInspectionSettings
#>
function Get-SfosSSLTLSInspectionSettings {
    # PSUseSingularNouns is suppressed on purpose. 'Settings' is not a plural container here
    # but the name of the entity itself - the API element is <SSLTLSInspectionSettings>, a
    # singleton holding one configuration, not a plural container.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '')]
    [CmdletBinding()]
    param(
        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        # Output parameters
        [switch]$AsXml
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $inner = '<Get><SSLTLSInspectionSettings></SSLTLSInspectionSettings></Get>'

    try {
        $response = Invoke-SfosApi -Firewall $params.Firewall `
            -Port $params.Port `
            -Username $params.Username `
            -Password $params.Password `
            -InnerXml $inner -SkipCertificateCheck:$params.SkipCertificateCheck -ErrorAction Stop
    }
    catch {
        throw "Error retrieving SSLTLSInspectionSettings: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'SSLTLSInspectionSettings' -Action 'get'

    $node = $XmlResponse.SelectSingleNode('/Response/SSLTLSInspectionSettings')
    if (-not $node) {
        throw 'SSLTLSInspectionSettings could not be retrieved from the firewall.'
    }

    if ($AsXml) {
        return $node
    }

    return [PSCustomObject]@{
        RSACA                   = [string]$node.RSACA
        ECCA                    = [string]$node.ECCA
        SSLv2SSLv3               = [string]$node.SSLv2SSLv3
        SSLCompression           = [string]$node.SSLCompression
        SSLConnectionsExceeded   = [string]$node.SSLConnectionsExceeded
        TLS13Decryption          = [string]$node.TLS13Decryption
        SSLTLSEngine             = [string]$node.SSLTLSEngine
        SSLTLSInspection         = [string]$node.SSLTLSInspection
    }
}

<#
        .SYNOPSIS
        Updates the SSL/TLS inspection settings on a Sophos Firewall.

        .DESCRIPTION
        Updates the device-wide SSL/TLS inspection settings, which apply to every HTTPS
        connection through the firewall with no per-rule scope, and take effect immediately.
        It needs an open connection from Connect-SfosFirewall, or the connection parameters
        supplied directly, and an account with permission to change the SSL/TLS inspection
        settings.

        .PARAMETER RSACA
        Optional. Name of the RSA CA certificate used for re-signing during decryption. If
        omitted, the current value is kept.

        .PARAMETER ECCA
        Optional. Name of the EC CA certificate used for re-signing during decryption. If
        omitted, the current value is kept.

        .PARAMETER SSLv2SSLv3
        Optional. Action for SSL 2.0/3.0 connections: Allow without decryption, Drop or
        Reject. If omitted, the current value is kept.

        .PARAMETER SSLCompression
        Optional. Action for connections using SSL compression: Allow without decryption,
        Drop or Reject. If omitted, the current value is kept.

        .PARAMETER SSLConnectionsExceeded
        Optional. Action applied once the maximum number of concurrent SSL connections is
        exceeded: Allow without decryption, Drop or Reject. If omitted, the current value is
        kept.

        .PARAMETER TLS13Decryption
        Optional. Action for TLS 1.3 connections: Decrypt as 1.3 or Downgrade to TLS 1.2 and
        decrypt. If omitted, the current value is kept.

        .PARAMETER SSLTLSEngine
        Optional. Whether the SSL/TLS inspection engine itself is on: Enabled or Disabled. If
        omitted, the current value is kept.

        .PARAMETER SSLTLSInspection
        Optional. Whether SSL/TLS traffic is inspected: Enabled or Disabled. If omitted, the
        current value is kept.

        .PARAMETER Firewall
        Optional. Host name or IP address of the firewall. If omitted, the value from the
        current connection is used.

        .PARAMETER Port
        Optional. TCP port of the management API, usually 4444. If omitted, the value from
        the current connection is used.

        .PARAMETER Username
        Optional. User name for the API login. The account needs permission to change the
        SSL/TLS inspection settings. If omitted, the value from the current connection is
        used.

        .PARAMETER Password
        Optional. Password for the API login, as a SecureString. If omitted, the value from
        the current connection is used.

        .PARAMETER SkipCertificateCheck
        Optional. Accepts the firewall certificate without validating it. Use this only for
        appliances that still present a self-signed certificate. If omitted, the certificate
        is validated.

        .PARAMETER Session
        Optional. A session object from Connect-SfosFirewall, or the name of a session that
        was registered with Connect-SfosFirewall -Name. Use it to address a specific firewall
        when you work with more than one at a time. Any connection parameter you pass
        explicitly still takes precedence. If omitted, the stored default connection is used.

        .INPUTS
        None. This cmdlet does not accept pipeline input.

        .OUTPUTS
        None. The cmdlet writes no output and raises an error if the firewall rejects the
        update.

        .NOTES
        The cmdlet reads the current settings first and resends every field, overriding only
        what you explicitly pass, so fields you do not pass keep their current value.

        Disabling SSLTLSEngine or SSLTLSInspection turns SSL/TLS inspection off for the whole
        appliance. Review the current settings with Get-SfosSSLTLSInspectionSettings and use
        -WhatIf before applying a change.

        .EXAMPLE
        Set-SfosSSLTLSInspectionSettings -RSACA "MyIssuingCA" -WhatIf

        Shows what the call would change without sending it to the firewall.

        .EXAMPLE
        Set-SfosSSLTLSInspectionSettings -RSACA "MyIssuingCA" -Confirm:$false

        Changes only the RSA re-signing CA, leaving every other field untouched, without
        asking for confirmation. Use this form only in scripts where the value has already
        been reviewed.

        .LINK
        https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

        .LINK
        Get-SfosSSLTLSInspectionSettings
#>
function Set-SfosSSLTLSInspectionSettings {
    # PSUseSingularNouns is suppressed on purpose. 'Settings' is not a plural container here
    # but the name of the entity itself - the API element is <SSLTLSInspectionSettings>, a
    # singleton holding one configuration, not a plural container.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '')]
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [string]$RSACA,
        [string]$ECCA,

        [ValidateSet('Allow without decryption', 'Drop', 'Reject')]
        [string]$SSLv2SSLv3,

        [ValidateSet('Allow without decryption', 'Drop', 'Reject')]
        [string]$SSLCompression,

        [ValidateSet('Allow without decryption', 'Drop', 'Reject')]
        [string]$SSLConnectionsExceeded,

        [ValidateSet('Decrypt as 1.3', 'Downgrade to TLS 1.2 and decrypt')]
        [string]$TLS13Decryption,

        [ValidateSet('Enabled', 'Disabled')]
        [string]$SSLTLSEngine,

        [ValidateSet('Enabled', 'Disabled')]
        [string]$SSLTLSInspection,

        # Connection parameters (optional - use stored context if not provided)
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,

        [object]$Session
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $existing = Get-SfosSSLTLSInspectionSettings -Firewall $params.Firewall `
        -Port $params.Port `
        -Username $params.Username `
        -Password $params.Password `
        -SkipCertificateCheck:$params.SkipCertificateCheck

    $bp = $PSBoundParameters
    $targetRsaCa = if ($bp.ContainsKey('RSACA')) { $RSACA } else { $existing.RSACA }
    $targetEcCa = if ($bp.ContainsKey('ECCA')) { $ECCA } else { $existing.ECCA }
    $targetSslv2Sslv3 = if ($bp.ContainsKey('SSLv2SSLv3')) { $SSLv2SSLv3 } else { $existing.SSLv2SSLv3 }
    $targetCompression = if ($bp.ContainsKey('SSLCompression')) { $SSLCompression } else { $existing.SSLCompression }
    $targetExceeded = if ($bp.ContainsKey('SSLConnectionsExceeded')) { $SSLConnectionsExceeded } else { $existing.SSLConnectionsExceeded }
    $targetTls13 = if ($bp.ContainsKey('TLS13Decryption')) { $TLS13Decryption } else { $existing.TLS13Decryption }
    $targetEngine = if ($bp.ContainsKey('SSLTLSEngine')) { $SSLTLSEngine } else { $existing.SSLTLSEngine }
    $targetInspection = if ($bp.ContainsKey('SSLTLSInspection')) { $SSLTLSInspection } else { $existing.SSLTLSInspection }

    if (-not $PSCmdlet.ShouldProcess("SSLTLSInspectionSettings on $($params.Firewall)", 'Update')) {
        return
    }

    $inner = @"
<Set operation="update">
  <SSLTLSInspectionSettings>
    <RSACA>$(ConvertTo-SfosXmlEscaped -Text ([string]$targetRsaCa))</RSACA>
    <ECCA>$(ConvertTo-SfosXmlEscaped -Text ([string]$targetEcCa))</ECCA>
    <SSLv2SSLv3>$(ConvertTo-SfosXmlEscaped -Text ([string]$targetSslv2Sslv3))</SSLv2SSLv3>
    <SSLCompression>$(ConvertTo-SfosXmlEscaped -Text ([string]$targetCompression))</SSLCompression>
    <SSLConnectionsExceeded>$(ConvertTo-SfosXmlEscaped -Text ([string]$targetExceeded))</SSLConnectionsExceeded>
    <TLS13Decryption>$(ConvertTo-SfosXmlEscaped -Text ([string]$targetTls13))</TLS13Decryption>
    <SSLTLSEngine>$(ConvertTo-SfosXmlEscaped -Text ([string]$targetEngine))</SSLTLSEngine>
    <SSLTLSInspection>$(ConvertTo-SfosXmlEscaped -Text ([string]$targetInspection))</SSLTLSInspection>
  </SSLTLSInspectionSettings>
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
        throw "Error updating SSLTLSInspectionSettings: $($_.Exception.Message)"
    }

    $XmlResponse = [xml]$response.Content
    Assert-SfosApiReturnSuccess -Xml $XmlResponse -ObjectName 'SSLTLSInspectionSettings' -Action 'update'
}

#endregion

