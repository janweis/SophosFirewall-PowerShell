#requires -Version 5.1
<#
    SophosFirewall.Core
    ====================
    PowerShell module that carries the transport layer for every Sophos Firewall (SFOS)
    domain module: connection and session state, HTTP(S) communication, the XML request
    envelope, XML escaping, and evaluation of the API response status. It has no knowledge
    of firewall entities such as hosts, services or rules; that lives in the domain modules
    that depend on this one.

    Also carries Connect-SfosWebAdmin, Invoke-SfosWebAdminRequest and
    Invoke-SfosWebAdminRestRequest, two undocumented, firmware-bound paths into the web admin
    interface (Web Admin Console) for the handful of screens that have no equivalent in the
    XML API, and Connect-SfosCliConsole, Send-SfosCliConsoleInput, Receive-SfosCliConsoleOutput and
    Disconnect-SfosCliConsole, a third undocumented, firmware-bound path into the appliance's
    own CLI console reached through that same web admin interface - see their own help before
    using any of them.

    Total Functions: 27 (16 exported, 11 internal helpers) - see README.md for the full
    cmdlet table.

    API reference:
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/
#>

#region Module Variables

# Default Sophos Firewall API port
[int]$script:DefaultSfosPort = 4444

# Session context for connection reuse across cmdlets
$script:SfosConnection = $null

# Named session registry for Connect-SfosFirewall -Name / -Session everywhere. A plain
# @{} hashtable literal's case sensitivity is not guaranteed across PowerShell versions,
# so the comparer is set explicitly - session names are looked up case-insensitively.
$script:SfosSessions = [System.Collections.Hashtable]::new([StringComparer]::OrdinalIgnoreCase)

# Guards the process-wide certificate callback under PS 5.1. ServicePointManager is static,
# so two calls in parallel runspaces could each save the other's temporary "accept all"
# callback as the original and leave validation permanently disabled.
$script:CertCallbackLock = [object]::new()

# Certificate bypass for PS 5.1, compiled instead of a script block. .NET can invoke
# ServerCertificateValidationCallback on a threadpool thread that has no runspace - measured
# during a GET's TLS handshake, not a POST's - and a script block there throws "There is no
# Runspace available to run scripts in this thread", which surfaces to the caller as a
# misleading "the underlying connection was closed" WebException instead of the real cause.
# Only built under PS 5.1, where it is actually used; PS 7+ passes -SkipCertificateCheck
# instead. Guarded so re-importing the module does not try to redefine the type.
if (($PSVersionTable.PSVersion.Major -le 5) -and (-not ([System.Management.Automation.PSTypeName]'SfosCertBypass').Type)) {
    Add-Type -TypeDefinition @'
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class SfosCertBypass {
    public static RemoteCertificateValidationCallback Callback =
        delegate(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; };
}
'@
}

# Base path for the web admin interface's own REST API, a third transport next to the
# documented XML API and the web admin controller. Domain modules never build this URL
# themselves; they pass a -Path relative to it to Invoke-SfosWebAdminRestRequest.
[string]$script:SfosWebAdminRestBaseUrl = '/api/firewall-config/v1'

#endregion

#region XML Helper Functions

<#
.SYNOPSIS
    Escapes XML special characters in a text string.

.DESCRIPTION
    Replaces the five XML special characters (&, <, >, ", ') with their entity form, so the
    text can be interpolated into request XML without breaking the document or letting the
    value inject extra elements. Every domain module passes every value it interpolates into
    XML through this cmdlet first, without exception - names, descriptions, filter values,
    member names.

.PARAMETER Text
    Required. The text to escape. Accepts pipeline input. An empty string is allowed.

.INPUTS
    System.String. Text can be piped in.

.OUTPUTS
    System.String. The XML-escaped text.

.EXAMPLE
    ConvertTo-SfosXmlEscaped -Text 'Smith & Sons'

    Returns 'Smith &amp; Sons'.

.EXAMPLE
    'Smith & Sons', 'A "B" C' | ConvertTo-SfosXmlEscaped

    Escapes each piped-in string in turn.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/
#>
function ConvertTo-SfosXmlEscaped {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowEmptyString()]
        [string]$Text
    )
    
    process {
        return ($Text `
                -replace '&', '&amp;' `
                -replace '<', '&lt;' `
                -replace '>', '&gt;' `
                -replace '"', '&quot;' `
                -replace "'", '&apos;')
    }
}

<#
.SYNOPSIS
    Builds a multipart/form-data request body. Internal helper, not exported.

.DESCRIPTION
    Builds the byte-exact body Invoke-SfosApi sends when a call carries a file upload: the
    request XML as its own raw (not URL-encoded) 'reqxml' part, followed by one part per
    file. Kept separate from Invoke-SfosApi so the body can be tested without a network
    call - measured for FormTemplate against a live firewall, and reused unmeasured for the
    other multipart operations that share the same field-name-equals-XML-element contract
    (Certificate, CertificateAuthority, CRL, TrustedMAC list, VPN client config).

    Built by hand rather than with Invoke-WebRequest -Form so the same code path runs under
    PowerShell 5.1, which has no -Form parameter. File content is read as bytes and written
    straight into the body stream, never through a string, so a binary upload such as a
    certificate is never subjected to character encoding.

.PARAMETER RequestXml
    Required. The complete request envelope, exactly as Invoke-SfosApi would otherwise
    URL-encode into the non-multipart body.

.PARAMETER MultipartFile
    Required. Hashtable of multipart field name to one file path or an array of file paths.
    The field name must match the XML element in RequestXml that references the upload; the
    element's text content must be the file's base name.
#>
function New-SfosMultipartRequestBody {
    # PSUseShouldProcessForStateChangingFunctions: the New- verb here builds an in-memory
    # byte array and reads local files; it changes nothing on the firewall or the caller's
    # system, so ShouldProcess would be a no-op prompt with nothing meaningful to confirm.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$RequestXml,

        [Parameter(Mandatory)]
        [hashtable]$MultipartFile
    )

    $boundary = 'SfosBoundary' + [guid]::NewGuid().ToString('N')
    $crlf = "`r`n"
    # No BOM: a BOM at the start of the 'reqxml' part would be sent to the firewall as part
    # of the XML text.
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

    $extensionContentType = @{
        '.xml'  = 'text/xml'
        '.html' = 'text/html'
        '.htm'  = 'text/html'
        '.txt'  = 'text/plain'
        '.csv'  = 'text/csv'
    }

    $stream = [System.IO.MemoryStream]::new()
    try {
        # reqxml is a form field like any other here, but its value is the raw request XML -
        # it must not be URL-encoded the way the non-multipart body encodes it, or the
        # firewall receives literal percent-escapes instead of the request.
        $reqxmlHeader = "--$boundary$crlf" +
        "Content-Disposition: form-data; name=`"reqxml`"$crlf" +
        "Content-Type: text/xml$crlf$crlf"
        $bytes = $utf8NoBom.GetBytes($reqxmlHeader)
        $stream.Write($bytes, 0, $bytes.Length)
        $bytes = $utf8NoBom.GetBytes($RequestXml)
        $stream.Write($bytes, 0, $bytes.Length)
        $bytes = $utf8NoBom.GetBytes($crlf)
        $stream.Write($bytes, 0, $bytes.Length)

        foreach ($fieldName in $MultipartFile.Keys) {
            foreach ($path in @($MultipartFile[$fieldName])) {
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
                    throw "MultipartFile field '$fieldName' refers to a file that does not exist: $path"
                }

                $fileName = Split-Path -Path $path -Leaf
                $extension = [System.IO.Path]::GetExtension($fileName).ToLowerInvariant()
                $contentType = 'application/octet-stream'
                if ($extensionContentType.ContainsKey($extension)) {
                    $contentType = $extensionContentType[$extension]
                }

                $fileHeader = "--$boundary$crlf" +
                "Content-Disposition: form-data; name=`"$fieldName`"; filename=`"$fileName`"$crlf" +
                "Content-Type: $contentType$crlf$crlf"
                $bytes = $utf8NoBom.GetBytes($fileHeader)
                $stream.Write($bytes, 0, $bytes.Length)

                # Binary-safe: file bytes go from disk straight into the stream, never
                # through a string, so a certificate or other binary upload is never run
                # through character encoding.
                $fileBytes = [System.IO.File]::ReadAllBytes($path)
                $stream.Write($fileBytes, 0, $fileBytes.Length)

                $bytes = $utf8NoBom.GetBytes($crlf)
                $stream.Write($bytes, 0, $bytes.Length)
            }
        }

        $bytes = $utf8NoBom.GetBytes("--$boundary--$crlf")
        $stream.Write($bytes, 0, $bytes.Length)

        return [PSCustomObject]@{
            Body        = $stream.ToArray()
            ContentType = "multipart/form-data; boundary=$boundary"
        }
    }
    finally {
        $stream.Dispose()
    }
}

<#
.SYNOPSIS
    Throws when an API response reports a failed login. Internal helper, not exported.

.DESCRIPTION
    A failed login is reported outside the entity status: a lowercase status element
    directly under Login, with no code attribute, in an otherwise empty HTTP 200 body. Left
    unchecked, such a response looks like "no records" to a Get and like success to every
    write.

.PARAMETER Content
    Required. Raw response body to check. Anything that is not text is ignored: a few
    operations answer with a file instead of XML, and a rejected login is always XML.
#>
function Assert-SfosApiLoginSuccess {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [object]$Content
    )

    # Certificate, certificate authority, CRL and form template answer with a downloaded
    # file, so the body arrives as a byte array. Declaring this parameter as a string made
    # the call fail on the binding, long before anything was read, and the caller saw a
    # type conversion error instead of the response.
    if ($Content -isnot [string]) {
        return
    }

    if (-not $Content) {
        return
    }

    # A non-XML body is not this function's problem - the caller parses and reports it.
    $xml = $null
    try {
        $xml = [xml]$Content
    }
    catch {
        return
    }

    $loginNode = $xml.SelectSingleNode('/Response/Login/status')
    if (-not $loginNode) {
        return
    }

    $loginStatus = [string]$loginNode.InnerText
    if ($loginStatus -and $loginStatus -notmatch 'Success') {
        throw "Sophos API login failed: $loginStatus"
    }
}

<#
.SYNOPSIS
    Sends a request to the Sophos Firewall XML API and returns the raw response.

.DESCRIPTION
    Wraps the caller-supplied inner XML in the API request envelope together with the login
    credentials, and posts it to the firewall's XML management API. Domain modules use this
    cmdlet for every read and write; call it directly only for troubleshooting or for XML the
    shipped domain modules do not yet cover. The response is returned unparsed - evaluate it
    with Get-SfosApiStatus or Assert-SfosApiReturnSuccess.

.PARAMETER Firewall
    Required in the default parameter set. Host name or IP address of the firewall.

.PARAMETER Port
    Optional. TCP port of the management API. Default 4444.

.PARAMETER Username
    Required in the default parameter set. User name for the API login, as plain text.

.PARAMETER Password
    Required in the default parameter set. Password for the API login, as a SecureString.

.PARAMETER InnerXml
    Required. The request body without the surrounding Request/Login envelope, for example
    '<Get><IPHost></IPHost></Get>'.

.PARAMETER ApiVersion
    Optional. APIVersion attribute for the Request element, for example '2200.1'. If
    omitted, the firewall processes the request using its own current schema version, which
    keeps one module compatible with several firmware levels.

.PARAMETER TimeoutSec
    Optional. Maximum time in seconds to wait for the HTTP response. Default 30. Pass 0 to
    fall back to the default of the underlying web request instead of enforcing a limit.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the firewall certificate without validating it. Use this only for
    appliances that still present a self-signed certificate. Belongs to the default
    parameter set; when calling with -Session, the session's own value is used instead.

.PARAMETER Session
    Required when used instead of the individual connection parameters. A session object
    from Connect-SfosFirewall, or the name of a session that was registered with
    Connect-SfosFirewall -Name. Firewall, Port, Username, Password and
    SkipCertificateCheck are all taken from it.

.PARAMETER MultipartFile
    Optional. Hashtable of multipart field name to one file path or an array of file paths,
    for the handful of operations that upload a file alongside the request XML (for example
    FormTemplate, Certificate, CertificateAuthority, CRL). The field name must match the XML
    element in -InnerXml that references the upload, and that element's text content must be
    the file's base name - the match between the two is how the firewall connects the
    uploaded file to the request. When omitted, the request is sent exactly as before this
    parameter existed: a single URL-encoded form field.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    Microsoft.PowerShell.Commands.WebResponseObject. The unparsed HTTP response from the
    firewall.

.EXAMPLE
    $securePw = Read-Host -AsSecureString
    $inner = '<Get><IPHost></IPHost></Get>'
    Invoke-SfosApi -Firewall 'firewall.example.com' -Port 4444 -Username 'admin' -Password $securePw -InnerXml $inner -SkipCertificateCheck

    Sends a raw Get request and returns the unparsed response.

.EXAMPLE
    Invoke-SfosApi -Firewall 'firewall.example.com' -Username 'admin' -Password $securePw -InnerXml $inner -TimeoutSec 5

    Fails fast against a host that might be unreachable, instead of waiting out the
    operating system's own default timeout.

.EXAMPLE
    Invoke-SfosApi -Session 'fw2' -InnerXml $inner

    Sends a raw request against a session that was registered earlier with
    Connect-SfosFirewall -Firewall 'fw2.example.test' -Credential $cred -Name 'fw2'.

.EXAMPLE
    $uploadInner = Get-Content .\add-formtemplate.xml -Raw
    Invoke-SfosApi -Session 'fw2' -InnerXml $uploadInner -MultipartFile @{ Template = 'C:\templates\portal.html' }

    Uploads a file alongside the request XML. The XML element referencing the upload
    ('Template') must equal the multipart field name, and its text must be the file's base
    name ('portal.html'), matching the file at the given path. The inner XML is read from a
    file here because the help renderer discards raw angle brackets together with the rest
    of the line.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Get-SfosApiStatus

.LINK
    Assert-SfosApiReturnSuccess
#>
function Invoke-SfosApi {
    [CmdletBinding(DefaultParameterSetName = 'Explicit')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Explicit')]
        [string]$Firewall,

        [Parameter(ParameterSetName = 'Explicit')]
        [int]$Port = $script:DefaultSfosPort,

        [Parameter(Mandatory, ParameterSetName = 'Explicit')]
        [string]$Username,

        [Parameter(Mandatory, ParameterSetName = 'Explicit')]
        [SecureString]$Password,

        [Parameter(Mandatory)]
        [string]$InnerXml,

        [string]$ApiVersion,

        [int]$TimeoutSec = 30,

        [Parameter(ParameterSetName = 'Explicit')]
        [switch]$SkipCertificateCheck,

        [hashtable]$MultipartFile,

        [Parameter(Mandatory, ParameterSetName = 'Session')]
        [object]$Session
    )

    if ($PSCmdlet.ParameterSetName -eq 'Session') {
        $resolvedSession = Resolve-SfosSessionArgument -Session $Session
        if (-not $resolvedSession) {
            throw 'Invoke-SfosApi -Session did not resolve to a usable session. Pass a registered session name or the object returned by Connect-SfosFirewall.'
        }
        $Firewall = $resolvedSession.Firewall
        $Port = $resolvedSession.Port
        $Username = $resolvedSession.Username
        $Password = $resolvedSession.Password
        $SkipCertificateCheck = [bool]$resolvedSession.SkipCertificateCheck
    }

    # Variables for secure handling and cleanup
    $plainPassword = $null
    $passwordBstr = $null
    $savedCertCallback = $null
    $certCallbackChanged = $false
    $certLockTaken = $false

    try {
        # Security: XML-escape credentials to prevent injection attacks
        $usernameEscaped = ConvertTo-SfosXmlEscaped -Text $Username
        
        # Convert Password SecureString to plaintext with BSTR cleanup.
        # PtrToStringBSTR, not PtrToStringAuto: a BSTR is length-prefixed and may contain
        # embedded null characters, which PtrToStringAuto would silently truncate at.
        $passwordBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
        $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordBstr)
        $passwordEscaped = ConvertTo-SfosXmlEscaped -Text $plainPassword
        
        $uri = ("https://{0}:{1}/webconsole/APIController" -f $Firewall, $Port)

        # APIVersion is optional. When omitted the firewall answers using its own current
        # schema version, which keeps a single module usable across firmware levels.
        $versionAttribute = ''
        if ($ApiVersion) {
            $versionAttribute = " APIVersion=`"$ApiVersion`""
        }
        $requestXml = "<Request$versionAttribute><Login><Username>$usernameEscaped</Username><Password>$passwordEscaped</Password></Login>$InnerXml</Request>"

        if ($MultipartFile -and $MultipartFile.Count -gt 0) {
            # Multipart transport: reqxml travels as its own raw part, and the file(s) as
            # further parts. Built by hand so the same code path runs under PS 5.1, which
            # has no -Form parameter on Invoke-WebRequest.
            $multipart = New-SfosMultipartRequestBody -RequestXml $requestXml -MultipartFile $MultipartFile

            $invokeParams = @{
                Uri         = $uri
                Method      = 'Post'
                Body        = $multipart.Body
                ContentType = $multipart.ContentType
                ErrorAction = 'Stop'
            }
        }
        else {
            # The body is form-encoded, so the XML has to be URL-encoded. Left unencoded, any
            # '&' - including every '&amp;' produced by XML escaping - terminates the reqxml
            # field and SFOS rejects the request with code 529 'Input request file is Invalid'.
            $body = 'reqxml=' + [uri]::EscapeDataString($requestXml)

            $invokeParams = @{
                Uri         = $uri
                Method      = 'Post'
                Body        = $body
                ErrorAction = 'Stop'
            }
        }

        # -TimeoutSec is identical on Invoke-WebRequest under PS 5.1 and PS 7+, so no version
        # branch is needed the way there is for -UseBasicParsing/-SkipCertificateCheck below.
        # 0 means "no enforced limit" - omit the parameter and let Invoke-WebRequest use its
        # own default rather than passing a literal 0, which Invoke-WebRequest would reject.
        if ($TimeoutSec -gt 0) {
            $invokeParams['TimeoutSec'] = $TimeoutSec
        }

        # -UseBasicParsing under PS 5.1: without it Invoke-WebRequest hands the response to
        # the Internet Explorer DOM parser, which throws NullReferenceException on any
        # machine that has no IE engine - Windows Server included. Every call would fail.
        # PS 7 dropped the parameter; passing it there is harmless but pointless.
        if ($PSVersionTable.PSVersion.Major -le 5) {
            $invokeParams['UseBasicParsing'] = $true
        }

        # Handle certificate validation for PS 5.1 vs PS 7+
        if ($SkipCertificateCheck) {
            if ($PSVersionTable.PSVersion.Major -le 5) {
                # Serialise the swap: the callback is process-wide, so a concurrent call
                # must not observe - and later restore - this call's temporary value.
                [System.Threading.Monitor]::Enter($script:CertCallbackLock)
                $certLockTaken = $true
                $savedCertCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
                $certCallbackChanged = $true
                [Net.ServicePointManager]::ServerCertificateValidationCallback = [SfosCertBypass]::Callback
            }
            elseif ($PSVersionTable.PSVersion.Major -gt 5) {
                # PS 7+: Use parameter instead of global callback
                $invokeParams['SkipCertificateCheck'] = $true
            }
        }

        try {
            $response = Invoke-WebRequest @invokeParams
        }
        catch {
            # Flatten the exception chain. PowerShell reports "The SSL connection could not
            # be established, see inner exception", and the domain functions re-throw only
            # that top-level text - the inner exception naming the actual cause
            # (RemoteCertificateNameMismatch, connection refused, ...) never reaches the
            # caller. Doing it here fixes it for all 53 of them at once.
            $messages = @()
            $current = $_.Exception
            while ($current) {
                if ($current.Message -and $messages -notcontains $current.Message) {
                    $messages += $current.Message
                }
                $current = $current.InnerException
            }
            throw ($messages -join ' -> ')
        }

        # Every response passes through here, so this is the one place that can catch a
        # failed login. SFOS answers it with HTTP 200 and nothing but the lowercase
        # <status> under <Login> - no entity, no status code. Left unchecked, Get-* would
        # return an empty result and every write would report success.
        Assert-SfosApiLoginSuccess -Content $response.Content

        return $response
    }
    finally {
        # Restore previous certificate validation callback. The flag is required: the
        # saved callback is normally $null, so a null check would skip the restore and
        # leave certificate validation disabled for the rest of the process.
        if ($certCallbackChanged) {
            [Net.ServicePointManager]::ServerCertificateValidationCallback = $savedCertCallback
        }

        if ($certLockTaken) {
            [System.Threading.Monitor]::Exit($script:CertCallbackLock)
        }
        
        # Free BSTR memory to prevent leaks
        if ($passwordBstr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::FreeBSTR($passwordBstr)
        }
        
        # Clear plaintext variables from memory
        $plainPassword = $null
    }
}

#endregion

#region Response Parsing

<#
.SYNOPSIS
    Extracts the status information from a Sophos Firewall API response.

.DESCRIPTION
    Reads one or more status elements from a parsed API response and returns their code and
    message. Looks first under /Response/ObjectName/Status when -ObjectName is given, then
    falls back to /Response/Status. Assert-SfosApiReturnSuccess uses this cmdlet internally;
    call it directly when troubleshooting a response, to see every status the firewall
    actually returned.

.PARAMETER Xml
    Required. The parsed XML response from the firewall.

.PARAMETER ObjectName
    Optional. Name of the entity element to look under for the status, for example 'Zone'.
    If omitted, only the top-level /Response/Status is checked.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject. One object per status found, with the
    properties Code, HasCode, Message and XPathHint. HasCode tells a missing code attribute
    apart from one that is present but empty, both of which leave Code empty. Returns
    nothing when the response carries no status at all.

.EXAMPLE
    Get-SfosApiStatus -Xml $response -ObjectName 'Zone'

    Reads the status of a Zone response.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Assert-SfosApiReturnSuccess
#>
function Get-SfosApiStatus {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [xml]$Xml,
        
        [string]$ObjectName
    )
    
    # SelectNodes, not property access: $Xml.Response.$ObjectName silently returns the CLR
    # member of XmlElement when the entity is called Name, Item or Count, and it collapses
    # several <Status> siblings - a bulk delete returns one per object - into a single
    # value whose .code reads "200 529".
    $statusNodes = @()
    $hint = $null

    if ($ObjectName) {
        # '<Status>' is not always an API status. Some entities carry a field of that name:
        # a FirewallRule and a NATRule both hold <Status>Enable</Status> as their enabled
        # flag, so a plain /Response/FirewallRule/Status matches six data fields on a
        # six-rule response and none of them says anything about the request.
        #
        # A node counts as an API status when it carries a 'code' attribute, or when its
        # parent is not a data object - data objects have a <Name>, status containers do
        # not. Both halves matter: dropping the @code test would hide a real error that
        # arrives alongside a named object, and dropping the Name test brings the
        # Enable/Disable fields back.
        $statusNodes = @($Xml.SelectNodes("/Response/$ObjectName/Status[@code or not(../Name)]"))
        $hint = "/Response/$ObjectName/Status"
    }

    if (-not $statusNodes.Count) {
        $statusNodes = @($Xml.SelectNodes('/Response/Status'))
        $hint = '/Response/Status'
    }

    if (-not $statusNodes.Count) {
        # A bare 'return', not 'return $null': the caller almost always wraps this in @(),
        # and @($null) is a one-element array holding $null rather than an empty one, which
        # reads as "one unreadable status" instead of "no status at all".
        return
    }

    # One object per status node, so a caller can tell which entity failed.
    #
    # HasCode is reported separately because GetAttribute returns an empty string for both
    # a missing 'code' attribute and one that is present but empty - two different answers
    # from the firewall that need different handling.
    foreach ($statusNode in $statusNodes) {
        [PSCustomObject]@{
            Code      = [string]$statusNode.GetAttribute('code')
            HasCode   = $statusNode.HasAttribute('code')
            Message   = [string]$statusNode.InnerText
            XPathHint = $hint
        }
    }
}

<#
.SYNOPSIS
    Throws when a Sophos Firewall API response does not report success.

.DESCRIPTION
    Checks the login status and the entity status codes of a parsed API response and throws
    a clear error naming the action and target if the request did not succeed. Domain
    modules call this cmdlet after every read and write, so a failed request surfaces as a
    thrown error instead of a silently wrong result. When no status is found at the path
    derived from -ObjectName or at the general fallback path, it searches the rest of the
    response once for any node that still looks like a status before giving up.

.PARAMETER Xml
    Required. The parsed XML response from the firewall.

.PARAMETER ObjectName
    Optional. Name of the entity element the status is expected under, for example 'Zone'.
    If omitted, only the top-level /Response/Status is checked before the fallback search.

.PARAMETER Action
    Optional. Short description of the action being performed, used in the error message,
    for example 'create'. Default 'execute request'. The leading verb also selects how two
    ambiguous answers are treated: a writing verb (create, update, set, edit, add, remove,
    delete, replace, upload, activate, deactivate, batch update) makes a response without
    any status a failure, and a deleting verb (remove, delete) replaces the firewall's
    misleading wording for code 528. Any other value, and an omitted -Action, keeps the
    lenient handling a read needs.

.PARAMETER Target
    Optional. Name of the target object, used in the error message.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    None. The cmdlet writes no output and throws an exception if the response reports a
    failure or an unrecognised status.

.NOTES
    Codes 200 and 216 count as success, 201/203/211-215 as success with a warning, and 217
    and 222 as a warning; every other code in the documented range, and every other
    undocumented code, throws - so an unrecognised status is never mistaken for success.

    When the fallback search finds a status outside the expected path, it still throws on a
    failure code and still succeeds - with a warning naming the actual path, so -ObjectName
    can be corrected for that operation - on a success code.

    A response carrying no status anywhere is an empty result for a read and an unconfirmed
    write for a writing action; it is therefore reported only in the second case. A status
    whose code attribute is present but empty is a failure of its own kind - the firewall
    refused the request in the form it was sent - and is named as such rather than as a
    status without a code.

    A rejection often carries a second block next to the status, <InvalidParams>, naming the
    exact element the firewall refused - a field no documentation source lists. Where that
    block carries at least one non-empty <Params> element, every such path is appended to the
    thrown message. An empty <InvalidParams /> changes nothing.

.EXAMPLE
    Assert-SfosApiReturnSuccess -Xml $response -ObjectName 'Zone' -Action 'create' -Target 'DMZ'

    Throws a descriptive error if creating the Zone 'DMZ' failed; otherwise returns nothing.

.EXAMPLE
    Assert-SfosApiReturnSuccess -Xml $response -ObjectName 'LocalServiceACL' -Action 'create' -Target 'ACL1'

    When the firewall rejects the request and names the offending element(s) in an
    InvalidParams block, the thrown message ends with "Invalid element(s): " followed by
    every element path the firewall listed, for example
    "Invalid element(s): /LocalServiceACL/Position.".

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Get-SfosApiStatus
#>
function Assert-SfosApiReturnSuccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [xml]$Xml,
        
        [string]$ObjectName,
        
        [string]$Action,
        
        [string]$Target
    )
    
    $actionPart = if ($Action) { $Action } else { 'execute request' }
    $targetPart = if ($Target) { " for '$Target'" } else { '' }

    # -Action is free text, but every value the modules pass leads with its verb, so the
    # verb is what the two checks below key on. Writing verbs are listed explicitly rather
    # than derived from "not a read": an -Action nobody classified, or none at all, has to
    # keep the lenient behaviour instead of turning into a new failure.
    $isWritingAction = $Action -match '^\s*(activate|add|batch update|create|deactivate|delete|edit|remove|replace|set|update|upload)\b'
    $isDeletingAction = $Action -match '^\s*(delete|remove)\b'

    # Authentication is reported outside the entity status and would otherwise slip past
    # every code check below. Invoke-SfosApi already catches this for live calls; the check
    # is repeated here for callers that hand in a parsed response directly.
    $loginNode = $Xml.SelectSingleNode('/Response/Login/status')
    if ($loginNode) {
        $loginStatus = [string]$loginNode.InnerText
        if ($loginStatus -and $loginStatus -notmatch 'Success') {
            throw "Sophos API login failed while trying to $actionPart$targetPart. $loginStatus"
        }
    }

    # Where-Object, not just @(): Get-SfosApiStatus returns $null when the response carries
    # no <Status> at all, and @($null) is a one-element array holding $null - not an empty
    # one. Without the filter the loop below inspects that $null and reports a status-less
    # response as a broken status.
    $statusList = @(Get-SfosApiStatus -Xml $Xml -ObjectName $ObjectName | Where-Object { $_ })

    # Fail-open guard: some operations land their status FLAT at a different path than the
    # nested Get/Remove shape -ObjectName points at, so the lookup above finds nothing there
    # and nothing at the /Response/Status fallback either. Returning at that point would
    # report success for a write that may have failed. Before treating "nothing at the
    # expected path" as "no status anywhere" (which is legitimately what an empty Get result
    # looks like), search the rest of the response once for any node the existing heuristic still
    # recognises as an API status: a Status carrying a code attribute, or a code-less Status
    # whose parent has no <Name> child. That second half is the same data-field exclusion
    # used above - a FirewallRule/NATRule's <Status>Enable</Status> sits next to <Name> and
    # stays excluded here too.
    $fallbackUsed = $false
    if (-not $statusList.Count) {
        $fallbackNodes = @($Xml.SelectNodes('//Status[@code or not(../Name)]') | Where-Object { $_ })
        if ($fallbackNodes.Count) {
            $fallbackUsed = $true
            $statusList = @($fallbackNodes | ForEach-Object {
                    $pathParts = @()
                    $ancestor = $_
                    while ($ancestor -and $ancestor.NodeType -eq [System.Xml.XmlNodeType]::Element) {
                        $pathParts = , $ancestor.Name + $pathParts
                        $ancestor = $ancestor.ParentNode
                    }
                    $actualPath = '/' + ($pathParts -join '/')
                    [PSCustomObject]@{
                        Code      = [string]$_.GetAttribute('code')
                        HasCode   = $_.HasAttribute('code')
                        Message   = [string]$_.InnerText
                        XPathHint = "$actualPath (found outside the expected path for -ObjectName '$ObjectName' - measure and correct -ObjectName for this operation)"
                    }
                })
        }
    }

    if (-not $statusList.Count) {
        # A response carrying no status anywhere is ambiguous, and the two readings pull in
        # opposite directions: for a read it is the normal shape of an empty result, for a
        # write it is "the firewall did nothing" - which used to be reported as success and
        # let a silent no-op through. So reads keep returning quietly and writes throw. An
        # entity that legitimately answers a write without any status needs a named
        # exception at its own call site, not a softer rule here.
        if ($isWritingAction) {
            throw "Sophos API returned no status at all while trying to $actionPart$targetPart. The firewall accepted the request but confirmed no effect, so the change cannot be assumed to have been applied - verify it on the firewall."
        }

        return
    }

    # A rejection often names the exact element it refused in a sibling <InvalidParams> block
    # - measured on LocalServiceACL, code 501, undocumented by every source that names the
    # entity's shape (attribute table, sample XML, a fetched object). Collected once for the
    # whole response rather than per status node: there is one such block per
    # rejected request, and every throw below that reports an actual failure appends it.
    # <InvalidParams /> with no <Params> child - the passing case - collects nothing here and
    # leaves every message exactly as it was.
    $invalidParamsHint = ''
    $invalidParamPaths = @($Xml.SelectNodes('//InvalidParams/Params') | Where-Object { $_ -and [string]$_.InnerText })
    if ($invalidParamPaths.Count) {
        $invalidParamsHint = ' Invalid element(s): ' + (($invalidParamPaths | ForEach-Object { [string]$_.InnerText }) -join ', ') + '.'
    }

    foreach ($status in $statusList) {
        # An empty result is reported as <Status>No. of records Zero.</Status> without a
        # code attribute. That is not a failure, so Get-* must not throw on it.
        #
        # Only that one wording is waved through. Treating *every* code-less status as an
        # empty result fails open: a filtered Get on ContentConditionList answers
        # <Status>Transaction fail</Status>, also without a code, and the caller would have
        # seen an empty list while matching objects existed. Same class of defect as the
        # login failure that used to read as success - so anything unrecognised throws.
        if (-not $status.Code) {
            if ($status.Message -match 'records\s+Zero') {
                continue
            }

            # A code attribute that is there but empty is a third case and says something
            # different: the request reached the entity and was refused in the form it was
            # sent. Measured on a Remove of WirelessNetworks addressed by <Name>, which
            # answers code="" while the same removal addressed by <HardwareName> answers
            # 200. Still a failure - only the message differs, because "without a code"
            # points the reader at the wrong thing.
            if ($status.HasCode) {
                throw "Sophos API returned an empty status code while trying to $actionPart$targetPart. The firewall refused the request in the form it was sent rather than failing on its content - check which identifying element this operation expects. '$($status.Message)' (StatusPath=$($status.XPathHint))$invalidParamsHint"
            }

            throw "Sophos API returned a status without a code while trying to $actionPart$targetPart. '$($status.Message)' (StatusPath=$($status.XPathHint))$invalidParamsHint"
        }

        $code = 0
        if (-not [int]::TryParse($status.Code, [ref]$code)) {
            throw "Sophos API returned an unreadable status code while trying to $actionPart$targetPart. Code '$($status.Code)' - $($status.Message) (StatusPath=$($status.XPathHint))$invalidParamsHint"
        }

        # Status codes per the table published by Sophos. The fallback-path warning is a
        # separate signal from the per-code messages below it: the status was found, but not
        # where -ObjectName expected it, which is as true on a 201 or a 217 as on a 200.
        $isSuccessCode = $code -eq 200 -or $code -eq 216 -or $code -eq 201 -or $code -eq 203 `
            -or ($code -ge 211 -and $code -le 215) -or $code -eq 217 -or $code -eq 222
        if ($fallbackUsed -and $isSuccessCode) {
            Write-Warning "Sophos API reported success (code $code) while trying to $actionPart$targetPart, but the status was found outside the expected path for -ObjectName '$ObjectName'. The operation likely succeeded; measure and correct -ObjectName for this operation. (StatusPath=$($status.XPathHint))"
        }

        if ($code -eq 200 -or $code -eq 216) {
            continue
        }

        if ($code -eq 201 -or $code -eq 203 -or ($code -ge 211 -and $code -le 215)) {
            Write-Warning "Sophos API reported code $code while trying to $actionPart$targetPart. $($status.Message)"
            continue
        }

        # The published table runs 200-216 and then resumes at 500, so 217-499 is undefined.
        # Only 217 and 222 are let through as a warning, because they occur on writes that
        # otherwise complete correctly, for example a WebFilterCategory created with an
        # external URL list, which answers 217 or 222 'Unable to get status message'.
        #
        # The rest of that range still throws. Waving through every undocumented code would
        # fail open - an unrecognised code would be reported as success while the firewall
        # did nothing, which is exactly the defect class this module has been bitten by
        # before. A wrongly reported failure is visible and harmless; a wrongly reported
        # success is neither.
        if ($code -eq 217 -or $code -eq 222) {
            Write-Warning "Sophos API returned code $code while trying to $actionPart$targetPart, which the published status table does not describe. The operation is expected to have succeeded, but verify the result on the firewall. $($status.Message)"
            continue
        }

        # 528 on a delete is answered with 'Trying to update default entities which are not
        # editable', and for a missing object every word of that is wrong - nothing is being
        # updated and no default entity is involved. The firewall uses the same code for a
        # genuinely undeletable built-in object, and the two cannot be told apart without an
        # extra read, so the message names both and keeps the original wording.
        if ($code -eq 528 -and $isDeletingAction) {
            throw "Sophos API error while trying to $actionPart$targetPart. Code 528 - the object does not exist, or it is a built-in entity that cannot be deleted; the firewall reports both cases with this code and its own wording covers only the second: '$($status.Message)' (StatusPath=$($status.XPathHint))$invalidParamsHint"
        }

        throw "Sophos API error while trying to $actionPart$targetPart. Code $code - $($status.Message) (StatusPath=$($status.XPathHint))$invalidParamsHint"
    }
}

#endregion

#region Session Management

<#
.SYNOPSIS
    Resolves a -Session argument to a session object. Internal helper, not exported.

.DESCRIPTION
    Accepts the same shapes a domain cmdlet's -Session parameter can receive: $null (passed
    straight through, meaning "no session"), a registered session name (looked up in the
    named-session registry, case-insensitively), an object already tagged as a session
    returned by Connect-SfosFirewall, or - as a fallback - any other object that at least has
    a Firewall property, so a caller who built a compatible object by hand is not blocked.
    Anything else throws.

.PARAMETER Session
    Required. The raw value bound to a cmdlet's -Session parameter.
#>
function Resolve-SfosSessionArgument {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [AllowNull()]
        [object]$Session
    )

    if ($null -eq $Session) {
        return $null
    }

    if ($Session -is [string]) {
        if ($script:SfosSessions.ContainsKey($Session)) {
            return $script:SfosSessions[$Session]
        }
        throw "No session named '$Session' is registered. Use Get-SfosSession to list registered sessions, or Connect-SfosFirewall -Name '$Session' to register one."
    }

    if ($Session.PSObject.TypeNames -contains 'SophosFirewall.Session') {
        return $Session
    }

    # Duck-typing fallback: accept anything that looks like a session object rather than
    # requiring the exact type, so a hand-built compatible object still works.
    if ($Session.PSObject.Properties.Match('Firewall').Count -gt 0) {
        return $Session
    }

    throw 'The value passed to -Session is neither a registered session name nor a session object. Use Get-SfosSession to list registered sessions, or pass the object returned by Connect-SfosFirewall.'
}

<#
.SYNOPSIS
    Resolves the connection parameters a cmdlet should use for an API call.

.DESCRIPTION
    Fills in Firewall, Port, Username, Password and SkipCertificateCheck from the active
    connection wherever the caller did not supply them explicitly, and throws a clear error
    if no connection information is available at all. Every domain cmdlet calls this once,
    at the start of its body, instead of reading the connection state itself. A value
    supplied directly for one of those parameters always takes precedence over both a passed
    -Session and the default connection.

.PARAMETER BoundParameters
    Required. The calling cmdlet's own $PSBoundParameters.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Collections.Hashtable. Contains the resolved Firewall, Port, Username, Password
    and SkipCertificateCheck, ready to splat into Invoke-SfosApi.

.NOTES
    Passing -Session uses that session as the base instead of the default connection set by
    Connect-SfosFirewall. Passing -Session $null explicitly switches the default connection
    off rather than keeping it.

.EXAMPLE
    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    Resolves the connection to use, typically called once in a cmdlet's begin block.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Connect-SfosFirewall
#>
function Resolve-SfosParameters {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [hashtable]$BoundParameters
    )

    $base = $script:SfosConnection
    if ($BoundParameters.ContainsKey('Session')) {
        # ContainsKey, not a truthiness test on the value: an explicit -Session $null must
        # switch off the default-session fallback, not be treated as "not supplied".
        $base = Resolve-SfosSessionArgument -Session $BoundParameters['Session']
    }

    $resolved = @{
        Firewall             = $BoundParameters.Firewall
        Port                 = $BoundParameters.Port
        Username             = $BoundParameters.Username
        Password             = $BoundParameters.Password
        SkipCertificateCheck = $BoundParameters.SkipCertificateCheck
    }

    if ($base) {
        if (-not $resolved.Firewall) {
            $resolved.Firewall = $base.Firewall
        }
        # ContainsKey again: 0 is falsy, so -not would treat an explicit -Port 0 as
        # "not supplied" and quietly substitute another port instead of rejecting it.
        if (-not $BoundParameters.ContainsKey('Port')) {
            $resolved.Port = $base.Port
        }
        if (-not $resolved.Username) {
            $resolved.Username = $base.Username
        }
        if (-not $resolved.Password) {
            $resolved.Password = $base.Password
        }
        # ContainsKey, not -not: an explicit -SkipCertificateCheck:$false must win over
        # a session that was opened with the switch enabled.
        if (-not $BoundParameters.ContainsKey('SkipCertificateCheck')) {
            $resolved.SkipCertificateCheck = $base.SkipCertificateCheck
        }
    }

    if (-not $resolved.Firewall -or -not $resolved.Username -or -not $resolved.Password) {
        throw 'No active Sophos Firewall connection found. Use Connect-SfosFirewall to establish a connection, pass -Session, or provide Firewall, Username, and Password explicitly.'
    }

    if (-not $BoundParameters.ContainsKey('Port') -and -not $resolved.Port) {
        $resolved.Port = $script:DefaultSfosPort
    }

    # Connect-SfosFirewall validates the range, this path did not: a negative port used to
    # travel all the way into the URI and surface as an opaque UriFormatException.
    if ($resolved.Port -lt 1 -or $resolved.Port -gt 65535) {
        throw "Port $($resolved.Port) is outside the valid range 1-65535."
    }

    return $resolved
}

<#
.SYNOPSIS
    Opens a connection to a Sophos Firewall for use by every other cmdlet.

.DESCRIPTION
    Stores the firewall address, credentials and connection options as the default
    connection, so subsequent cmdlets in this suite can be called without connection
    parameters. Call it once at the start of a session. Use -Name to hold more than one
    connection at the same time and address a specific one later with a cmdlet's own
    -Session parameter.

.PARAMETER Firewall
    Required. Host name or IP address of the firewall.

.PARAMETER Port
    Optional. TCP port of the management API. Default 4444.

.PARAMETER Credential
    Required. A PSCredential holding the API user name and password.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the firewall certificate without validating it. Use this only for
    appliances that still present a self-signed certificate.

.PARAMETER Name
    Optional. Registers this connection under a name in the session registry, so it can be
    referenced later as -Session '<Name>' from any cmdlet, or listed with Get-SfosSession,
    without holding a reference to the returned object. Lookup is case-insensitive. A
    connection made without -Name still becomes the default session, just without a registry
    entry.

.PARAMETER NoDefault
    Optional. Keeps the current default session unchanged instead of replacing it with this
    connection. Only meaningful together with -Name; without -Name this switch has no effect
    and the connection still becomes the default, because there would otherwise be no way to
    reach it again.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject. The session object, with the properties
    Firewall, Port, Username, Password and SkipCertificateCheck. Pass it to another cmdlet's
    -Session parameter, or splat it directly.

.NOTES
    The password is kept as a SecureString, never as plain text. This cmdlet does not itself
    send a request to the firewall; the credentials are only validated on first use by
    another cmdlet.

.EXAMPLE
    $cred = Get-Credential -Message 'Sophos Firewall Admin'
    Connect-SfosFirewall -Firewall '192.168.1.1' -Port 4444 -Credential $cred -SkipCertificateCheck

    Opens a connection and makes it the default for every subsequent cmdlet call.

.EXAMPLE
    $cred = Get-Credential -Message 'Sophos Firewall Admin'
    Connect-SfosFirewall -Firewall 'fw1.example.test' -Credential $cred -Name 'fw1'
    Connect-SfosFirewall -Firewall 'fw2.example.test' -Credential $cred -Name 'fw2' -NoDefault
    Get-SfosSession

    Holds two connections at once: fw1 becomes the default session, fw2 is registered but
    does not replace it.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Disconnect-SfosFirewall

.LINK
    Get-SfosSession
#>
function Connect-SfosFirewall {
    # PSUseShouldProcessForStateChangingFunctions is suppressed on purpose. Connecting only
    # stores session data in this process and reads from the firewall to verify it; nothing
    # on the appliance changes, so there is nothing for ShouldProcess to confirm.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Firewall,

        [ValidateRange(1, 65535)]
        [int]$Port = $script:DefaultSfosPort,

        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [pscredential]$Credential,

        [switch]$SkipCertificateCheck,

        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [switch]$NoDefault
    )

    $session = [PSCustomObject]@{
        Firewall             = $Firewall
        Port                 = $Port
        Username             = $Credential.UserName
        Password             = $Credential.Password
        SkipCertificateCheck = [bool]$SkipCertificateCheck
    }
    $session.PSObject.TypeNames.Insert(0, 'SophosFirewall.Session')

    if ($Name) {
        $script:SfosSessions[$Name] = $session
    }

    # -NoDefault only has an effect together with -Name: without a registered name there is
    # no other way to reach this connection again, so treating a bare -NoDefault as "make no
    # default at all" would just lose the session. See .PARAMETER NoDefault.
    if (-not ($NoDefault -and $Name)) {
        $script:SfosConnection = $session
    }

    Write-Verbose "Connected to Sophos Firewall at $Firewall`:$Port as $($Credential.UserName)"
    return $session
}

<#
.SYNOPSIS
    Closes one, several, or all Sophos Firewall sessions.

.DESCRIPTION
    Removes stored connection state so it can no longer be used by other cmdlets; nothing is
    sent to the firewall, this only clears local session data. Four mutually exclusive ways
    to select what to close: no parameter clears the default session, -Name or -Session
    removes one named session from the registry, and -All clears the default session and
    empties the entire registry.

.PARAMETER Name
    Required in this parameter set. The registered name of the session to remove.

.PARAMETER Session
    Required in this parameter set. A session object from Connect-SfosFirewall, or the name
    of a session that was registered with Connect-SfosFirewall -Name. Accepts pipeline input.

.PARAMETER All
    Required in this parameter set. Closes the default session and every registered named
    session.

.INPUTS
    System.Object. Session can be piped in, for example from Get-SfosSession.

.OUTPUTS
    None.

.NOTES
    -Name and -Session also clear the default session when the session being removed is
    currently the default one. -Session accepts the session object itself, so
    Get-SfosSession | Disconnect-SfosFirewall works directly.

    This cmdlet never contacts the firewall. The XML management API keeps no server-side
    session for a request: every call carries the user name and password inline in its own
    <Login> element, there is no session cookie or token in any response, and repeated calls
    with the same credentials succeed without limit [measured against a live appliance,
    SFOS 22.0]. There is consequently nothing on the appliance to close. The only "Logout"
    operation in the API reference, LiveUserLogout under CONFIGURE > Authentication, does not
    end the API connection itself - it uses an administrator's credentials to force-end a
    different, unrelated session: that of a live network user authenticated through captive
    portal or hotspot. Calling it here would misrepresent what this cmdlet does.

.EXAMPLE
    Disconnect-SfosFirewall

    Closes the default session.

.EXAMPLE
    Disconnect-SfosFirewall -Name 'fw2'

    Closes the session registered under the name 'fw2'.

.EXAMPLE
    Get-SfosSession -Name 'fw2' | Disconnect-SfosFirewall

    Closes the session found by Get-SfosSession.

.EXAMPLE
    Disconnect-SfosFirewall -All

    Closes every open and registered session.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Connect-SfosFirewall

.LINK
    Get-SfosSession
#>
function Disconnect-SfosFirewall {
    # PSUseShouldProcessForStateChangingFunctions is suppressed on purpose. Disconnecting drops
    # session data held in this process; the firewall is never contacted, so there is nothing
    # for ShouldProcess to confirm. Measured, not assumed - see .NOTES above: the XML API
    # authenticates every request inline and keeps no server-side session, and the API
    # reference's only logout operation (LiveUserLogout) ends a captive-portal user's session,
    # not the API connection. There is nothing this cmdlet could send.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    # PSReviewUnusedParameter: -All only selects the 'All' parameter set; $PSCmdlet.ParameterSetName
    # drives the body, so the switch's value itself is never read once it has done that job.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'All')]
    [CmdletBinding(DefaultParameterSetName = 'Default')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [string]$Name,

        [Parameter(Mandatory, ParameterSetName = 'Session', ValueFromPipeline)]
        [object]$Session,

        [Parameter(ParameterSetName = 'All')]
        [switch]$All
    )

    process {
        switch ($PSCmdlet.ParameterSetName) {
            'Default' {
                if ($script:SfosConnection) {
                    Write-Verbose "Disconnected from Sophos Firewall at $($script:SfosConnection.Firewall)"
                    $script:SfosConnection = $null
                }
            }
            'Name' {
                if (-not $script:SfosSessions.ContainsKey($Name)) {
                    throw "No session named '$Name' is registered. Use Get-SfosSession to list registered sessions."
                }
                $removed = $script:SfosSessions[$Name]
                $script:SfosSessions.Remove($Name)
                if ($script:SfosConnection -and $script:SfosConnection -eq $removed) {
                    $script:SfosConnection = $null
                }
                Write-Verbose "Disconnected session '$Name' from Sophos Firewall at $($removed.Firewall)"
            }
            'Session' {
                # Get-SfosSession's own view object (Name/Firewall/Port/Username/
                # SkipCertificateCheck/IsDefault, deliberately without Password) is not the
                # same object reference as the registry entry and carries no
                # 'SophosFirewall.Session' PSTypeName, so Resolve-SfosSessionArgument's
                # duck-typing fallback would pass it through unchanged - and the reference
                # match below would then find nothing and silently disconnect nothing, the
                # exact "answers success, changes nothing" failure this project's rules
                # single out as the worst outcome available. Route it through its own Name
                # instead so 'Get-SfosSession -Name x | Disconnect-SfosFirewall' resolves to
                # the actual registered object.
                $target = $Session
                if ($target -isnot [string] -and
                    $target.PSObject.TypeNames -notcontains 'SophosFirewall.Session' -and
                    $target.PSObject.Properties.Match('Name').Count -gt 0) {
                    $target = [string]$target.Name
                }

                $resolved = Resolve-SfosSessionArgument -Session $target
                if ($resolved) {
                    foreach ($key in @($script:SfosSessions.Keys)) {
                        if ($script:SfosSessions[$key] -eq $resolved) {
                            $script:SfosSessions.Remove($key)
                        }
                    }
                    if ($script:SfosConnection -and $script:SfosConnection -eq $resolved) {
                        $script:SfosConnection = $null
                    }
                    Write-Verbose "Disconnected session from Sophos Firewall at $($resolved.Firewall)"
                }
            }
            'All' {
                $script:SfosConnection = $null
                $script:SfosSessions.Clear()
                Write-Verbose 'Disconnected all Sophos Firewall sessions.'
            }
        }
    }
}

<#
.SYNOPSIS
    Lists registered Sophos Firewall sessions, or one specific session by name.

.DESCRIPTION
    Returns a view of the sessions that were registered with Connect-SfosFirewall -Name,
    showing which one is currently the default. The stored password is never part of the
    output.

.PARAMETER Name
    Optional. Returns only the session registered under this name. Throws if no session with
    that name is registered. If omitted, every registered session is returned.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject. One object per session, with the properties
    Name, Firewall, Port, Username, SkipCertificateCheck and IsDefault.

.EXAMPLE
    Get-SfosSession

    Lists every registered session.

.EXAMPLE
    Get-SfosSession -Name 'fw2'

    Returns the session registered under the name 'fw2'.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Connect-SfosFirewall
#>
function Get-SfosSession {
    # PSUseSingularNouns: 'Session' is already singular - this cmdlet returns either every
    # registered session (no -Name) or exactly one (-Name), same as every other Get-Sfos*.
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [string]$Name
    )

    if ($Name) {
        if (-not $script:SfosSessions.ContainsKey($Name)) {
            throw "No session named '$Name' is registered. Use Connect-SfosFirewall -Name '$Name' to register one."
        }
        $entry = $script:SfosSessions[$Name]
        return [PSCustomObject]@{
            Name                 = $Name
            Firewall             = $entry.Firewall
            Port                 = $entry.Port
            Username             = $entry.Username
            SkipCertificateCheck = $entry.SkipCertificateCheck
            IsDefault            = [bool]($script:SfosConnection -and $script:SfosConnection -eq $entry)
        }
    }

    foreach ($key in @($script:SfosSessions.Keys | Sort-Object)) {
        $entry = $script:SfosSessions[$key]
        [PSCustomObject]@{
            Name                 = $key
            Firewall             = $entry.Firewall
            Port                 = $entry.Port
            Username             = $entry.Username
            SkipCertificateCheck = $entry.SkipCertificateCheck
            IsDefault            = [bool]($script:SfosConnection -and $script:SfosConnection -eq $entry)
        }
    }
}

#endregion

#region Web Admin Console

<#
.SYNOPSIS
    Runs a script block with the PS 5.1 certificate bypass active. Internal helper, not
    exported.

.DESCRIPTION
    Carries the certificate-bypass ceremony shared by every web admin request path: take the
    process-wide lock, save the current ServerCertificateValidationCallback, install the
    compiled bypass callback, run the script block, and restore the saved callback and release
    the lock in a finally - always, including when the script block throws. Only does any of
    this under Windows PowerShell 5.1 and only when -SkipCertificateCheck is passed; otherwise
    it runs the script block directly, unchanged, since PowerShell 7's own
    -SkipCertificateCheck parameter needs no global state at all.

    Callers still add 'SkipCertificateCheck' = $true to their own -InvokeParams for the PS 7
    path themselves; this helper only ever touches the PS 5.1 callback.

.PARAMETER ScriptBlock
    Required. The code to run with the bypass active, typically a single Invoke-WebRequest
    call (or, for Invoke-SfosRawWebRequest, the whole request/response handling). It can also
    carry an entire multi-step flow - Connect-SfosWebAdmin passes its whole multi-request login
    here, and the callback deliberately stays active across every request the block makes, not
    just the first. Its output is returned unchanged.

.PARAMETER SkipCertificateCheck
    Optional. Whether the caller wants the firewall certificate accepted without validation.
    When this is not set, or the process is running PowerShell 7 or later, the script block
    runs with no bypass and no lock is taken.
#>
function Invoke-SfosWithCertificateBypass {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)]
        [scriptblock]$ScriptBlock,

        [switch]$SkipCertificateCheck
    )

    if (-not ($SkipCertificateCheck -and $PSVersionTable.PSVersion.Major -le 5)) {
        return & $ScriptBlock
    }

    # Shares the same process-wide lock as every other PS 5.1 certificate bypass in this
    # module: ServicePointManager's callback is static, so two independent locks would give
    # each other no protection at all against a concurrent call.
    [System.Threading.Monitor]::Enter($script:CertCallbackLock)
    try {
        $savedCertCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
        [Net.ServicePointManager]::ServerCertificateValidationCallback = [SfosCertBypass]::Callback
        & $ScriptBlock
    }
    finally {
        [Net.ServicePointManager]::ServerCertificateValidationCallback = $savedCertCallback
        [System.Threading.Monitor]::Exit($script:CertCallbackLock)
    }
}

<#
.SYNOPSIS
    Detects an unauthenticated web admin response. Internal helper, not exported.

.DESCRIPTION
    The web admin controller and its REST interface both answer a request that is missing its
    session or CSRF token with one of two bodies instead of an error status: the login page
    itself (detected by the string 'loginstylesheet'), or an unrelated-looking
    '{"status":"Session Expired"}' body on some GET-based screens. Neither looks like a
    parsing failure or a recognised error, so a caller that does not check for them explicitly
    reads an empty or malformed result instead of a clear cause. Callers still build their own
    error text, since the two request functions using this describe the failure differently
    (mode number vs. method/path).

.PARAMETER Content
    Required. The raw response body to check. Accepts an empty string.
#>
function Test-SfosWebAdminNotAuthenticated {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Content
    )

    if ($Content -match 'loginstylesheet') {
        return 'LoginPage'
    }

    if ($Content -match '^\s*\{\s*"status"\s*:\s*"Session Expired"\s*\}\s*$') {
        return 'SessionExpired'
    }

    return $null
}

<#
.SYNOPSIS
    Reads one inline script variable off the web admin login page. Internal helper, not
    exported.

.DESCRIPTION
    The web admin start page loaded during login carries several identity values as inline
    'Cyberoam.<name> = "..."' script assignments (applianceKey, displayModel, version,
    firmwareVersionOrgFormat). All four are read with the same shape of regular expression,
    differing only in the variable name; this helper carries that pattern once instead of once
    per field. A variable absent from the page is not an error - a firmware update can change
    or drop any of these without notice - so a non-match returns $null rather than throwing.

.PARAMETER PageContent
    Required. The HTML of the web admin start page (index.jsp) to search.

.PARAMETER VariableName
    Required. The Cyberoam.<name> variable to read, for example 'applianceKey'.
#>
function Get-SfosWebAdminInlineScriptVariable {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$PageContent,

        [Parameter(Mandatory)]
        [string]$VariableName
    )

    $match = [regex]::Match($PageContent, "Cyberoam\.$VariableName\s*=\s*['""]([^'""]*)['""]")
    if ($match.Success) {
        return $match.Groups[1].Value
    }

    return $null
}

<#
.SYNOPSIS
    Builds the header set shared by every web admin request. Internal helper, not exported.

.DESCRIPTION
    X-Requested-With and Referer are required on every request against the web admin
    controller and its REST interface - see Invoke-SfosWebAdminRequest and
    Invoke-SfosWebAdminRestRequest for what an appliance answers when either is missing. This
    helper builds that pair once instead of once per caller, and optionally adds the two
    headers only the REST transport needs: 'Accept: application/json' and 'X-Csrf-Token'.

.PARAMETER BaseUri
    Required. The web admin session's base URI, used to build the Referer.

.PARAMETER Csrf
    Optional. The CSRF token to send as the 'X-Csrf-Token' header. The header is only added
    when this parameter is passed.

.PARAMETER IncludeAccept
    Optional. Adds 'Accept' = 'application/json' to the header set.
#>
function Get-SfosWebAdminHeader {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [string]$BaseUri,

        [string]$Csrf,

        [switch]$IncludeAccept
    )

    $headers = @{
        'X-Requested-With' = 'XMLHttpRequest'
        'Referer'          = "$BaseUri/webconsole/webpages/index.jsp"
    }

    if ($IncludeAccept) {
        $headers['Accept'] = 'application/json'
    }

    if ($PSBoundParameters.ContainsKey('Csrf')) {
        $headers['X-Csrf-Token'] = $Csrf
    }

    return $headers
}

<#
.SYNOPSIS
    Logs into the Sophos Firewall's web admin interface and returns a session context.

.DESCRIPTION
    Logs into the Sophos Firewall's web admin interface (Web Admin Console - the interface
    the appliance itself names in its own login log) and returns a session context for
    Invoke-SfosWebAdminRequest and Invoke-SfosWebAdminRestRequest. This is not the
    documented XML management API, reachable instead through Invoke-SfosApi, and not the
    appliance's separate CLI console reached through the web UI's own "Console" button. It is
    UNDOCUMENTED and can change or break on any firmware update without notice; use it only
    where a domain module needs a web admin screen that has no equivalent in the XML API.
    Each call opens its own fresh session - no token or cookie is cached across calls to this
    cmdlet.

.PARAMETER Firewall
    Optional. Host name or IP address of the firewall. If omitted, the value from the current
    connection is used.

.PARAMETER Port
    Optional. TCP port of the management API, usually 4444. If omitted, the value from the
    current connection is used.

.PARAMETER Username
    Optional. User name for the web admin login. If omitted, the value from the current
    connection is used.

.PARAMETER Password
    Optional. Password for the web admin login, as a SecureString. If omitted, the value from
    the current connection is used. Unpacked to plain text only for the instant the login
    request is built, and cleared again in a finally block.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the firewall certificate without validating it. Use this only for
    appliances that still present a self-signed certificate. If omitted, the certificate is
    validated.

.PARAMETER Session
    Optional. A session object from Connect-SfosFirewall, or the name of a session that was
    registered with Connect-SfosFirewall -Name. Use it to address a specific firewall when you
    work with more than one at a time. Any connection parameter you pass explicitly still
    takes precedence. If omitted, the stored default connection is used.

.PARAMETER AcceptLoginDisclaimer
    Optional. Confirms a login disclaimer configured on the appliance, on behalf of the
    account logging in. Without this switch, logging in to an appliance that shows a login
    disclaimer fails with an error describing the disclaimer.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject. The web admin session, with the properties
    BaseUri, WebSession, Csrf, SkipCertificateCheck and RestApiToken (the access token cookie
    the JSON REST interface requires; empty if the login answer did not carry one). Pass it to
    Invoke-SfosWebAdminRequest or Invoke-SfosWebAdminRestRequest.

    The start page loaded during login also carries the appliance's identity, which this
    cmdlet reads out of the same page instead of costing the caller a second request:
    ApplianceKey (serial number), DisplayModel, Version and FirmwareVersionOrgFormat. Each is
    $null if its variable is not present on the page (older or different firmware), never an
    error.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Firewall '192.0.2.10' -Port 4444 -Username 'admin' -Password $securePw -SkipCertificateCheck
    Invoke-SfosWebAdminRequest -WebAdminSession $webAdmin -Mode 5002

    Logs into the web admin interface directly and reads its filter catalog.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Session 'fw1'

    Logs into the web admin interface using a connection registered earlier with
    Connect-SfosFirewall -Name 'fw1'.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Invoke-SfosWebAdminRequest
#>
function Connect-SfosWebAdmin {
    # PSUseShouldProcessForStateChangingFunctions is suppressed on purpose, matching
    # Connect-SfosFirewall's own reasoning: this only performs a login and returns a session
    # context in this process; no configuration on the appliance changes, so there is nothing
    # for ShouldProcess to confirm. Unlike Connect-SfosFirewall, this does contact the
    # appliance on every call - but that contact is a login, not a write.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AcceptLoginDisclaimer
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $baseUri = "https://{0}:{1}" -f $params.Firewall, $params.Port
    $invokeCommon = @{
        UseBasicParsing = $true
        TimeoutSec      = 30
    }

    if ($params.SkipCertificateCheck -and $PSVersionTable.PSVersion.Major -gt 5) {
        $invokeCommon['SkipCertificateCheck'] = $true
    }

    # The whole login exchange (root request, credential POST, optional disclaimer
    # confirmation, start-page GET) runs inside one certificate-bypass window, since the PS
    # 5.1 callback is process-wide and has to stay in place for every request this login
    # makes, not just the first. The password's own try/finally wraps that whole window in
    # this function's own scope; the script block only ever reads $plainPassword through its
    # closure over this scope, the same way it already reads $baseUri and $params.
    $plainPassword = $null
    $passwordBstr = [IntPtr]::Zero

    try {
        $passwordBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($params.Password)
        $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordBstr)

        $loginScriptBlock = {
            try {
                $rootResponse = Invoke-WebRequest -Uri "$baseUri/" -SessionVariable webSession -ErrorAction Stop @invokeCommon
            }
            catch {
                throw "Could not reach the Sophos Firewall web console at $baseUri : $($_.Exception.Message)"
            }
            if ($rootResponse.StatusCode -ne 200) {
                throw "Sophos Firewall web console at $baseUri returned HTTP $($rootResponse.StatusCode) while opening a session."
            }

            $loginJson = @{ username = $params.Username; password = $plainPassword; languageid = '1' } | ConvertTo-Json -Compress
            $loginBody = 'mode=151&json=' + [uri]::EscapeDataString($loginJson)

            try {
                $loginResponse = Invoke-WebRequest -Uri "$baseUri/webconsole/Controller" -Method Post `
                    -Body $loginBody -ContentType 'application/x-www-form-urlencoded' `
                    -WebSession $webSession -ErrorAction Stop @invokeCommon
            }
            catch {
                throw "Sophos Firewall web console login failed for '$($params.Username)' on $baseUri : $($_.Exception.Message)"
            }

            # The login answer carries a second cookie next to JSESSIONID: __Secure-ACCESS-TOKEN, a
            # JWT scoped to Path=/api/firewall-config - the actual credential the JSON REST interface
            # (Invoke-SfosWebAdminRestRequest) checks; JSESSIONID alone answers 401 there regardless
            # of path. Under Windows PowerShell 5.1 the classic CookieContainer drops this cookie
            # outright, because both Set-Cookie values arrive joined by a comma into one header and
            # its parser only reads the first of the two - not a path-scoping effect, the cookie
            # never reaches the container at all. PowerShell 7 keeps both values separate and is not
            # affected. Reading the raw header directly, on both versions, sidesteps that parser
            # rather than depending on it. Matched without splitting on the comma, since the token
            # itself never contains one.
            $restApiToken = $null
            $tokenMatch = [regex]::Match([string]$loginResponse.RawContent, '__Secure-ACCESS-TOKEN=([^;,]+)')
            if ($tokenMatch.Success) {
                $restApiToken = $tokenMatch.Groups[1].Value
            }

            $loginResult = $null
            try {
                $loginResult = $loginResponse.Content | ConvertFrom-Json -ErrorAction Stop
            }
            catch {
                throw "Sophos Firewall web console login for '$($params.Username)' on $baseUri did not answer with the expected JSON. The console interface may have changed."
            }

            if (-not $loginResult.PSObject.Properties.Match('status').Count -or [int]$loginResult.status -ne 200) {
                throw "Sophos Firewall web console login failed for '$($params.Username)' on $baseUri (status '$($loginResult.status)')."
            }

            # A successful login (status 200) does not by itself mean the session is usable: an
            # appliance with a login disclaimer configured answers with redirectionURL pointing at
            # AccessBanner.html instead of index.jsp, and the session stays at that banner until it
            # is confirmed with mode=716 (Modes.LOGIN_DISCLAIMER), accessaction 1 for "I accept" or
            # 2 for "I decline" - only "I accept" is implemented here.
            #
            # The confirmation has to be sent immediately after the login answer, with no other
            # request in between - measured, not a style choice. Fetching index.jsp first discards
            # the session: the confirmation then answers {"status":"Session Expired"} and the
            # session is dead, needing a fresh login. This is why the check below runs, and either
            # throws or confirms, before index.jsp is ever requested - on every path, including the
            # one that gives up.
            $redirectionUrl = $null
            if ($loginResult.PSObject.Properties.Match('redirectionURL').Count -gt 0) {
                $redirectionUrl = [string]$loginResult.redirectionURL
            }

            $otherRedirection = $null
            if ($redirectionUrl -match 'AccessBanner') {
                $disclaimerText = [string]$loginResult.disclaimer_message
                $disclaimerText = ($disclaimerText -replace '\s+', ' ').Trim()
                if ($disclaimerText.Length -gt 200) {
                    $disclaimerText = $disclaimerText.Substring(0, 200) + '...'
                }

                if (-not $AcceptLoginDisclaimer) {
                    throw "Sophos Firewall web console login for '$($params.Username)' on $baseUri shows a login disclaimer. The session is not usable until the disclaimer is confirmed - pass -AcceptLoginDisclaimer to confirm it on behalf of this account, or disable the disclaimer on the appliance. Disclaimer text: $disclaimerText"
                }

                $disclaimerJsonObj = [ordered]@{
                    accessaction = 1
                    languageid   = $loginResult.languageid
                    uname        = $loginResult.username
                }
                if ($loginResult.PSObject.Properties.Match('iviewfromwebadmin').Count -gt 0) {
                    $disclaimerJsonObj['iviewfromwebadmin'] = $loginResult.iviewfromwebadmin
                }
                if ($loginResult.PSObject.Properties.Match('myAccountAdmin').Count -gt 0) {
                    $disclaimerJsonObj['myAccountAdmin'] = $loginResult.myAccountAdmin
                }
                $disclaimerJson = $disclaimerJsonObj | ConvertTo-Json -Compress
                $disclaimerBody = 'mode=716&json=' + [uri]::EscapeDataString($disclaimerJson)

                # The Referer decides whether this request is answered at all: without it the
                # appliance replies with the login page, and with X-Requested-With but no Referer it
                # reports the session as expired. Both are sent, as the console itself does.
                $disclaimerHeaders = @{
                    'X-Requested-With' = 'XMLHttpRequest'
                    'Referer'          = "$baseUri/webconsole/webpages/login.jsp"
                }

                try {
                    $disclaimerResponse = Invoke-WebRequest -Uri "$baseUri/webconsole/Controller" -Method Post `
                        -Body $disclaimerBody -ContentType 'application/x-www-form-urlencoded' `
                        -Headers $disclaimerHeaders `
                        -WebSession $webSession -ErrorAction Stop @invokeCommon
                }
                catch {
                    throw "Sophos Firewall web console login disclaimer confirmation failed for '$($params.Username)' on $baseUri : $($_.Exception.Message)"
                }

                # A confirmation sent too late (the session was already discarded, see above) answers
                # with space-separated decimal character codes instead of JSON text - measured on a
                # session that had been invalidated this way. Decode that shape before parsing so the
                # failure surfaces as the clear error below, not as a JSON parser error.
                $disclaimerContent = [string]$disclaimerResponse.Content
                if ($disclaimerContent -match '^[\d\s]+$') {
                    $disclaimerContent = -join (@($disclaimerContent -split '\s+' | Where-Object { $_ -ne '' }) | ForEach-Object { [char][int]$_ })
                }

                $disclaimerResult = $null
                try {
                    $disclaimerResult = $disclaimerContent | ConvertFrom-Json -ErrorAction Stop
                }
                catch {
                    throw "Sophos Firewall web console login disclaimer confirmation for '$($params.Username)' on $baseUri did not answer with the expected JSON. The console interface may have changed."
                }

                # status is not guaranteed numeric here: a confirmation sent too late answers with
                # the text "Session Expired" instead of a status code (see the decode step above).
                # [int]::TryParse - not a direct cast - so that text fails the check cleanly instead
                # of throwing an unrelated type-conversion error.
                $disclaimerStatusOk = $false
                if ($disclaimerResult.PSObject.Properties.Match('status').Count -gt 0) {
                    $parsedStatus = 0
                    if ([int]::TryParse([string]$disclaimerResult.status, [ref]$parsedStatus) -and $parsedStatus -eq 200) {
                        $disclaimerStatusOk = $true
                    }
                }
                if (-not $disclaimerStatusOk) {
                    throw "Sophos Firewall web console login disclaimer confirmation failed for '$($params.Username)' on $baseUri (status '$($disclaimerResult.status)')."
                }
            }
            elseif ($redirectionUrl -and $redirectionUrl -notmatch 'index\.jsp') {
                $otherRedirection = $redirectionUrl
            }

            try {
                $pageResponse = Invoke-WebRequest -Uri "$baseUri/webconsole/webpages/index.jsp" `
                    -WebSession $webSession -ErrorAction Stop @invokeCommon
            }
            catch {
                throw "Could not load the Sophos Firewall web console start page on $baseUri after login: $($_.Exception.Message)"
            }

            # Same shape as the four identity variables read below, reusing that helper - but
            # its general regex matches an empty value too (['"]([^'"]*)['"]), where the
            # hand-written pattern this replaced required at least one character. A missing or
            # empty token still has to fail the same way, so that is checked explicitly here
            # instead of relying on a non-match. 'c$rFt0k3n' is single-quoted so the literal
            # dollar sign reaches the helper unchanged - a double-quoted string would try to
            # interpolate '$rFt0k3n' as a variable.
            $csrfToken = Get-SfosWebAdminInlineScriptVariable -PageContent $pageResponse.Content -VariableName 'c\$rFt0k3n'
            if ([string]::IsNullOrEmpty($csrfToken)) {
                if ($otherRedirection) {
                    throw "Sophos Firewall web console login for '$($params.Username)' on $baseUri redirected to '$otherRedirection' after login, so the session is not usable. The console interface may have changed."
                }
                throw "Could not read the CSRF token from the Sophos Firewall web console start page on $baseUri. The console interface may have changed."
            }

            # The same start page also carries the appliance's identity as inline script
            # variables. Read here, once, since the page was already loaded for the CSRF token -
            # a cmdlet that needs this data would otherwise have to load the page a second time.
            # Each match is optional: a variable absent from the page (older/different firmware)
            # yields $null, not an error.

            return [PSCustomObject]@{
                BaseUri                  = $baseUri
                WebSession               = $webSession
                Csrf                     = $csrfToken
                SkipCertificateCheck     = [bool]$params.SkipCertificateCheck
                RestApiToken             = $restApiToken
                ApplianceKey             = Get-SfosWebAdminInlineScriptVariable -PageContent $pageResponse.Content -VariableName 'applianceKey'
                DisplayModel             = Get-SfosWebAdminInlineScriptVariable -PageContent $pageResponse.Content -VariableName 'displayModel'
                Version                  = Get-SfosWebAdminInlineScriptVariable -PageContent $pageResponse.Content -VariableName 'version'
                FirmwareVersionOrgFormat = Get-SfosWebAdminInlineScriptVariable -PageContent $pageResponse.Content -VariableName 'firmwareVersionOrgFormat'
            }
        }

        return Invoke-SfosWithCertificateBypass -SkipCertificateCheck:([bool]$params.SkipCertificateCheck) -ScriptBlock $loginScriptBlock
    }
    finally {
        if ($passwordBstr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordBstr)
        }
        $plainPassword = $null
    }
}

<#
.SYNOPSIS
    Sends one request to the Sophos Firewall web admin interface's controller.

.DESCRIPTION
    Sends one request to the Sophos Firewall web admin interface's controller (Web Admin
    Console) and returns the parsed response. This path is undocumented and can change or
    break on any firmware update; use it only for a web admin screen with no equivalent in
    the documented XML management API, and note it is not the appliance's separate CLI
    console. Call only a mode you have verified yourself - an unrecognized mode is a write
    against the web admin interface, not necessarily a read, and can change settings or
    reboot or shut down the appliance instead of just reading data.

.PARAMETER WebAdminSession
    Required. The session context returned by Connect-SfosWebAdmin.

.PARAMETER Mode
    Required. The web admin controller mode to call, as an integer identifying the screen or
    action on the web admin controller.

.PARAMETER Json
    Optional. The JSON body for this mode, as a compact string. Only used with -Method Post
    (the default). Default '{}'.

.PARAMETER RequestObject
    Optional. A JSON object, as a compact string, sent as the body field 'requestObj' instead
    of - or, if -Json is also given, alongside - 'json'. Only used with -Method Post. If
    omitted, no 'requestObj' field is sent, exactly as before this parameter existed.

.PARAMETER Operation
    Optional. An integer sent as the body field 'operation', for the handful of modes that
    dispatch on a separate operation code next to the mode number. Only used with -Method
    Post. If omitted, no 'operation' field is sent, exactly as before this parameter existed.

.PARAMETER Method
    Optional. The HTTP method to use against the controller: 'Post' (default) sends mode and
    Json as a form-urlencoded body; 'Get' sends mode and QueryParameter as query string
    parameters and no body.

.PARAMETER QueryParameter
    Optional. Additional query string parameters to send with -Method Get, as a hashtable of
    name to value. Values are URL-encoded. Not used with -Method Post.

.PARAMETER AjaxRequest
    Optional. Adds '__RequestType=ajax' and a millisecond timestamp to the POST body. Only
    used with -Method Post (the default). Required by some web admin screens - without it the
    appliance answers HTTP 200 with an empty body instead of an error. If omitted, the body is
    sent exactly as before this parameter existed.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject for a JSON response (every mode this cmdlet
    served before -AjaxRequest existed). System.String, the raw response body, for a response
    whose Content-Type is XML - cast it with [xml] to parse it.

.NOTES
    The headers X-Requested-With and Referer are always sent on every request. A request
    missing them can be answered with the web admin login page instead of the requested
    data; some GET-based screens instead answer an unrelated '{"status":"Session Expired"}'
    body when the session or CSRF token is not accepted otherwise. Both cases are detected
    here and turned into a clear error, rather than an opaque parsing failure or a silently
    empty result.

    Which screens answer XML instead of JSON is read from the response's own Content-Type,
    not assumed from the mode number.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Session 'fw1'
    Invoke-SfosWebAdminRequest -WebAdminSession $webAdmin -Mode 5002 -Json '{}'

    Reads the web admin interface's filter catalog against a registered session.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Session 'fw1'
    Invoke-SfosWebAdminRequest -WebAdminSession $webAdmin -Method Get -Mode 300 -QueryParameter @{ operation = 1659 }

    Reads a web admin screen that is served as a GET with query parameters instead of a POST.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Session 'fw1'
    Invoke-SfosWebAdminRequest -WebAdminSession $webAdmin -Mode 1329 -Json '{"reqmode":"svr_status"}' -AjaxRequest

    Reads the appliance's overall service status widget, which only answers when the request
    is marked as an AJAX call.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Session 'fw1'
    Invoke-SfosWebAdminRequest -WebAdminSession $webAdmin -Mode 1322 -RequestObject '{"cpuInfo":1,"uptime":1}' -AjaxRequest

    Reads the appliance's dashboard control center widget for two fields in a single call.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Session 'fw1'
    Invoke-SfosWebAdminRequest -WebAdminSession $webAdmin -Mode 300 -Operation 4318 -Json '{}'

    Reads a screen that dispatches on a separate operation code within one generic mode.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Connect-SfosWebAdmin
#>
function Invoke-SfosWebAdminRequest {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$WebAdminSession,

        [Parameter(Mandatory)]
        [int]$Mode,

        [string]$Json = '{}',

        [string]$RequestObject,

        [ValidateSet('Post', 'Get')]
        [string]$Method = 'Post',

        [hashtable]$QueryParameter,

        [switch]$AjaxRequest,

        [Nullable[int]]$Operation
    )

    $headers = Get-SfosWebAdminHeader -BaseUri $WebAdminSession.BaseUri

    $controllerUri = "$($WebAdminSession.BaseUri)/webconsole/Controller?csrf=$($WebAdminSession.Csrf)"

    $invokeParams = @{
        WebSession      = $WebAdminSession.WebSession
        Headers         = $headers
        UseBasicParsing = $true
        TimeoutSec      = 30
        ErrorAction     = 'Stop'
    }

    if ($Method -eq 'Get') {
        $uri = $controllerUri
        if ($QueryParameter) {
            foreach ($key in $QueryParameter.Keys) {
                $uri += "&$key=" + [uri]::EscapeDataString([string]$QueryParameter[$key])
            }
        }
        $uri += "&mode=$Mode"

        $invokeParams['Uri'] = $uri
        $invokeParams['Method'] = 'Get'
    }
    else {
        $body = "mode=$Mode&json=" + [uri]::EscapeDataString($Json)
        if ($null -ne $Operation) {
            $body += "&operation=$Operation"
        }
        if ($RequestObject) {
            $body += "&requestObj=" + [uri]::EscapeDataString($RequestObject)
        }
        if ($AjaxRequest) {
            $unixMillis = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            $body += "&__RequestType=ajax&t=$unixMillis"
        }

        $invokeParams['Uri'] = $controllerUri
        $invokeParams['Method'] = 'Post'
        $invokeParams['Body'] = $body
        $invokeParams['ContentType'] = 'application/x-www-form-urlencoded'
    }

    # The certificate callback Connect-SfosWebAdmin installs for PS 5.1 is restored before
    # that cmdlet returns, so every later request in the same web admin session - this one
    # included - has to re-apply -SkipCertificateCheck itself rather than relying on a
    # callback left over from login.
    if ($WebAdminSession.SkipCertificateCheck -and $PSVersionTable.PSVersion.Major -gt 5) {
        $invokeParams['SkipCertificateCheck'] = $true
    }

    try {
        $response = Invoke-SfosWithCertificateBypass -SkipCertificateCheck:([bool]$WebAdminSession.SkipCertificateCheck) -ScriptBlock {
            Invoke-WebRequest @invokeParams
        }
    }
    catch {
        throw "Sophos Firewall web console request (mode $Mode) failed: $($_.Exception.Message)"
    }

    switch (Test-SfosWebAdminNotAuthenticated -Content ([string]$response.Content)) {
        'LoginPage' {
            throw "Sophos Firewall web console request (mode $Mode) received the login page instead of data. This happens when the session is no longer valid, or when the required headers 'X-Requested-With: XMLHttpRequest' and 'Referer' are missing from the request."
        }
        'SessionExpired' {
            # Some GET-based screens answer this instead of the login page when the session or
            # CSRF token is not accepted. It is neither the login page nor a recognised error
            # status, so a caller that does not check for it explicitly reads an empty result
            # and reports success.
            throw "Sophos Firewall web console request (mode $Mode) reported 'Session Expired'. This happens when the session is no longer valid or the CSRF token was not accepted."
        }
    }

    # Most modes answer JSON, but the system graph widgets (reached with -AjaxRequest) answer
    # XML instead - the appliance's own Content-Type says which, so that is what decides the
    # parse path here rather than the mode number. An XML response is handed back as the raw
    # string; the caller casts it with [xml] itself.
    $contentType = [string]$response.Headers['Content-Type']
    if ($contentType -match 'xml') {
        return [string]$response.Content
    }

    try {
        return $response.Content | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Sophos Firewall web console request (mode $Mode) did not answer with the expected JSON. The console interface may have changed."
    }
}

<#
.SYNOPSIS
    Sends one HTTP request with System.Net.HttpWebRequest. Internal helper, not exported.

.DESCRIPTION
    Used only by Invoke-SfosWebAdminRestRequest under Windows PowerShell 5.1, where
    Invoke-WebRequest cannot be used: its CookieContainer always rebuilds the wire-level
    Cookie header at send time, silently dropping a manually added 'Cookie' entry in
    -Headers, and that REST interface only accepts its access token as such a header (see
    that cmdlet's own help). A plain HttpWebRequest with no CookieContainer sends the header
    unchanged.

    Kept separate from Invoke-SfosWebAdminRestRequest so the request can be exercised in a
    test without a network call - the caller mocks this cmdlet instead of Invoke-WebRequest
    when running under PS 5.1. Carries its own certificate-bypass handling (compiled
    callback, process-wide lock, restore in finally), the same pattern used everywhere else
    in this module for PS 5.1.

.PARAMETER Uri
    Required. The absolute request URI.

.PARAMETER Method
    Required. The HTTP method, for example 'Get' or 'Patch'.

.PARAMETER Headers
    Optional. Request headers as a hashtable. 'Accept' and 'Referer' are set through the
    matching HttpWebRequest properties, since HttpWebRequest rejects them from its generic
    Headers collection; every other entry is added as-is, including a manually built
    'Cookie' header.

.PARAMETER Body
    Optional. Request body text, UTF-8 encoded onto the wire. Omit for a request with no
    body. Kept as a string rather than a byte array so a mocked test can assert on it with
    the same equality check used for Invoke-WebRequest's own -Body parameter.

.PARAMETER ContentType
    Optional. Content-Type of -Body. Only meaningful together with -Body.

.PARAMETER TimeoutSec
    Optional. Request timeout in seconds. Default 30.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the remote certificate without validating it, using the same
    compiled-callback bypass Invoke-SfosApi uses under PS 5.1.

.OUTPUTS
    System.Management.Automation.PSCustomObject with StatusCode, Content and Headers,
    mirroring the properties of an Invoke-WebRequest response that the callers of this
    cmdlet actually read.
#>
function Invoke-SfosRawWebRequest {
    # PSReviewUnusedParameter: every one of these is read inside the script block passed to
    # Invoke-SfosWithCertificateBypass - a closure over this function's own scope, resolved at
    # runtime - which the analyzer's static parameter-usage check does not look into.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Uri')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Method')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Headers')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Body')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'ContentType')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'TimeoutSec')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [string]$Method,

        [hashtable]$Headers = @{},

        [string]$Body,

        [string]$ContentType,

        [int]$TimeoutSec = 30,

        [switch]$SkipCertificateCheck
    )

    return Invoke-SfosWithCertificateBypass -SkipCertificateCheck:$SkipCertificateCheck -ScriptBlock {
        $webRequest = [Net.HttpWebRequest]::Create($Uri)
        $webRequest.Method = $Method.ToUpperInvariant()
        $webRequest.Timeout = $TimeoutSec * 1000
        foreach ($headerName in $Headers.Keys) {
            switch ($headerName) {
                'Accept' { $webRequest.Accept = $Headers[$headerName] }
                'Referer' { $webRequest.Referer = $Headers[$headerName] }
                default { $webRequest.Headers.Add($headerName, $Headers[$headerName]) }
            }
        }

        if ($Body) {
            if ($ContentType) {
                $webRequest.ContentType = $ContentType
            }
            $bodyBytes = [Text.Encoding]::UTF8.GetBytes($Body)
            $webRequest.ContentLength = $bodyBytes.Length
            $requestStream = $webRequest.GetRequestStream()
            try {
                $requestStream.Write($bodyBytes, 0, $bodyBytes.Length)
            }
            finally {
                $requestStream.Close()
            }
        }

        try {
            $webResponse = $webRequest.GetResponse()
        }
        catch [Net.WebException] {
            # GetResponse() throws on every non-2xx status, and the WebException carries the
            # full error response (status + body) in its Response property - which is never
            # assigned to $webResponse and would otherwise stay open until the garbage
            # collector finalises it. Under .NET Framework (PS 5.1) ServicePointManager
            # defaults to two connections per host:port, so two unclosed error responses
            # against the same firewall block every further call. A genuine network failure
            # (DNS, timeout, connection refused) has no Response at all; that case is
            # rethrown unchanged.
            $errorResponse = $_.Exception.Response
            if ($null -eq $errorResponse) {
                throw
            }
            try {
                $errorStatusCode = [int]$errorResponse.StatusCode
                $errorReader = New-Object IO.StreamReader($errorResponse.GetResponseStream())
                $errorBody = $errorReader.ReadToEnd()
            }
            finally {
                $errorResponse.Close()
            }
            if ($errorBody.Length -gt 500) {
                $errorBody = $errorBody.Substring(0, 500) + '...'
            }
            throw "HTTP $Method $Uri returned status $errorStatusCode`: $errorBody"
        }
        try {
            $responseHeaders = @{}
            foreach ($key in $webResponse.Headers.AllKeys) {
                $responseHeaders[$key] = $webResponse.Headers[$key]
            }
            $responseReader = New-Object IO.StreamReader($webResponse.GetResponseStream())
            $responseContent = $responseReader.ReadToEnd()

            [PSCustomObject]@{
                StatusCode = [int]$webResponse.StatusCode
                Content    = $responseContent
                Headers    = $responseHeaders
            }
        }
        finally {
            $webResponse.Close()
        }
    }
}

<#
.SYNOPSIS
    Sends one request to the Sophos Firewall web admin interface's own REST API.

.DESCRIPTION
    Sends one request to the Sophos Firewall web admin interface's own JSON REST API
    (/api/firewall-config/v1) - a third transport next to the documented XML API and the
    mode-based Controller endpoint that Invoke-SfosWebAdminRequest speaks - and returns the
    parsed JSON response. It is UNDOCUMENTED and can change or break on any firmware update
    without notice; use it only for a web admin screen verified to use this REST shape
    rather than the Controller shape, since an unfamiliar path is a write against the web
    admin interface, not necessarily a read. Uses the session cookie and CSRF token from
    Connect-SfosWebAdmin.

.PARAMETER WebAdminSession
    Required. The session context returned by Connect-SfosWebAdmin.

.PARAMETER Path
    Required. The resource path, relative to the fixed base /api/firewall-config/v1, for
    example '/administration/xml-api/settings'.

.PARAMETER Method
    Optional. The HTTP method to send: 'Get' (default), 'Patch', 'Post', 'Put' or 'Delete'.

.PARAMETER Body
    Optional. An object serialised to JSON and sent as the request body with
    Content-Type: application/json. Omit for a plain 'Get'.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject. The parsed JSON response.

.NOTES
    The headers X-Requested-With, Referer and X-Csrf-Token are always sent. A request
    missing them can be answered with the web admin login page instead of the requested
    data, or with an unrelated '{"status":"Session Expired"}' body; both are detected here
    and turned into a clear error, rather than an opaque parsing failure or a silently empty
    result.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Session 'fw1'
    Invoke-SfosWebAdminRestRequest -WebAdminSession $webAdmin -Path '/administration/xml-api/settings'

    Reads the current state of a web admin REST resource.

.EXAMPLE
    $webAdmin = Connect-SfosWebAdmin -Session 'fw1'
    Invoke-SfosWebAdminRestRequest -WebAdminSession $webAdmin -Method Patch `
        -Path '/administration/xml-api/settings' `
        -Body @{ apiAccess = $true; allowedHosts = @(@{ name = 'ExampleHost' }) }

    Writes a full replacement state to the same resource.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Connect-SfosWebAdmin
#>
function Invoke-SfosWebAdminRestRequest {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$WebAdminSession,

        [Parameter(Mandatory)]
        [string]$Path,

        [ValidateSet('Get', 'Patch', 'Post', 'Put', 'Delete')]
        [string]$Method = 'Get',

        [object]$Body
    )

    $isPS5 = $PSVersionTable.PSVersion.Major -le 5

    $headers = Get-SfosWebAdminHeader -BaseUri $WebAdminSession.BaseUri -Csrf $WebAdminSession.Csrf -IncludeAccept

    # Windows PowerShell 5.1's classic CookieContainer drops the __Secure-ACCESS-TOKEN cookie the
    # login answer sends alongside JSESSIONID (see Connect-SfosWebAdmin): both cookies arrive in
    # one comma-joined Set-Cookie header and its parser only keeps the first one, so the token
    # never reaches WebSession.Cookies and this endpoint answers 401 "Token missing or invalid" -
    # JSESSIONID alone is never enough here, regardless of cookie path handling. Connect-SfosWebAdmin
    # reads the token from the raw login response instead and carries it on the session object;
    # sending it as an explicit header is the only way left to use it. PowerShell 7 keeps both
    # cookies in its CookieContainer correctly, so -WebSession already sends this one and adding
    # the header again would duplicate it.
    if ($isPS5) {
        if ([string]::IsNullOrEmpty($WebAdminSession.RestApiToken)) {
            throw "Sophos Firewall web admin REST request ($Method $Path) has no access token on this session. Under Windows PowerShell 5.1 the JSON REST interface requires the __Secure-ACCESS-TOKEN cookie the login answer carries, which this session does not have. Reconnect with Connect-SfosWebAdmin and retry."
        }
        $headers['Cookie'] = "__Secure-ACCESS-TOKEN=$($WebAdminSession.RestApiToken)"
    }

    $uri = "$($WebAdminSession.BaseUri)$script:SfosWebAdminRestBaseUrl$Path"

    $bodyJson = $null
    if ($PSBoundParameters.ContainsKey('Body')) {
        $bodyJson = $Body | ConvertTo-Json -Compress -Depth 10
    }

    # PS 7's -SkipCertificateCheck is applied through $invokeParams below; the PS 5.1
    # compiled-callback bypass is applied inside Invoke-SfosRawWebRequest itself.

    try {
        if ($isPS5) {
            # Invoke-WebRequest always attaches its own CookieContainer under Windows
            # PowerShell 5.1 - the one from -WebSession, or an internal one when -WebSession
            # is omitted - and .NET then rebuilds the wire-level Cookie header from that
            # container at send time, silently discarding whatever 'Cookie' value was set
            # through -Headers. Measured both ways: with -WebSession and without, both still
            # answer 401 even though the header carries the right token. Invoke-SfosRawWebRequest
            # sends a manually added Cookie header unchanged because it uses no CookieContainer
            # at all; everything else (headers, body, timeout, error surfacing) mirrors the
            # PowerShell 7 path below.
            $response = Invoke-SfosRawWebRequest -Uri $uri -Method $Method -Headers $headers `
                -Body $bodyJson -ContentType 'application/json' `
                -SkipCertificateCheck:([bool]$WebAdminSession.SkipCertificateCheck)
        }
        else {
            $invokeParams = @{
                Uri             = $uri
                Method          = $Method
                Headers         = $headers
                UseBasicParsing = $true
                TimeoutSec      = 30
                ErrorAction     = 'Stop'
                WebSession      = $WebAdminSession.WebSession
            }
            if ($null -ne $bodyJson) {
                $invokeParams['Body'] = $bodyJson
                $invokeParams['ContentType'] = 'application/json'
            }
            if ($WebAdminSession.SkipCertificateCheck) {
                $invokeParams['SkipCertificateCheck'] = $true
            }
            $response = Invoke-WebRequest @invokeParams
        }
    }
    catch {
        throw "Sophos Firewall web admin REST request ($Method $Path) failed: $($_.Exception.Message)"
    }

    switch (Test-SfosWebAdminNotAuthenticated -Content ([string]$response.Content)) {
        'LoginPage' {
            throw "Sophos Firewall web admin REST request ($Method $Path) received the login page instead of data. This happens when the session is no longer valid, or when the required headers 'X-Requested-With: XMLHttpRequest', 'Referer' and 'X-Csrf-Token' are missing from the request."
        }
        'SessionExpired' {
            throw "Sophos Firewall web admin REST request ($Method $Path) reported 'Session Expired'. This happens when the session is no longer valid or the CSRF token was not accepted."
        }
    }

    try {
        return $response.Content | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Sophos Firewall web admin REST request ($Method $Path) did not answer with the expected JSON. The interface may have changed."
    }
}

#endregion

#region Archive Response Parsing

<#
.SYNOPSIS
    Reads a tar archive returned by the Sophos Firewall API as a file response.

.DESCRIPTION
    Parses the tar archive that Certificate, CertificateAuthority, CRL and FormTemplate
    return instead of XML: an Entities.xml holding the same Response envelope a normal Get
    returns, describing every matching object, plus one file per object. Domain modules pass
    the raw response bytes to this cmdlet instead of parsing the archive themselves. A
    firmware defect can corrupt a file entry's tar header and make every entry after it
    unreadable; this cmdlet does not throw on that - it returns every file read successfully
    before the break and reports the truncation instead.

.PARAMETER Bytes
    Required. The raw response body, exactly as received - never routed through a string or
    a character encoding, so binary file content stays byte-exact.

.PARAMETER ExtractTo
    Optional. Directory to write the contained files to, preserving their relative path from
    the archive root. Created if it does not exist. Without this parameter, files are only
    returned in memory via the Bytes property of each entry in .Files.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject with the properties:
    Entities (the parsed Entities.xml as an [xml] document, or $null if none was found),
    Files (an array of objects with Name and Bytes, plus Path when -ExtractTo was used;
    empty array if the archive holds no readable file), Truncated (whether the tar block
    chain broke before the end of the archive), and TruncatedAfter (the name of the last
    file entry read cleanly before the break, or $null if nothing broke or the very first
    entry was already unreadable).

.NOTES
    The firewall double-UTF8-encodes any non-ASCII byte inside a tar header's name field,
    which shifts every later field and breaks the header checksum - every file after that
    entry becomes unreachable through the tar structure, though its bytes are still present
    in the response. Entities.xml is read independently of the block chain by scanning for
    its own envelope, so object metadata stays available even when a file entry is
    corrupted; only the affected object's own file content is lost.

.EXAMPLE
    $inner = Get-Content .\get-certificateauthority.xml -Raw
    $response = Invoke-SfosApi -Session 'fw1' -InnerXml $inner
    $archive = ConvertFrom-SfosArchive -Bytes $response.Content

    Reads every CertificateAuthority object's metadata from $archive.Entities, even if one
    object's certificate file could not be extracted.

.EXAMPLE
    $archive = ConvertFrom-SfosArchive -Bytes $response.Content -ExtractTo 'C:\Sfos\Export'

    Also writes every file the archive contains to disk and records the written path on
    each entry in .Files.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/
#>
function ConvertFrom-SfosArchive {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)]
        [byte[]]$Bytes,

        [string]$ExtractTo
    )

    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    $ascii = [System.Text.Encoding]::ASCII

    # Entities.xml is located by scanning the raw bytes for its own envelope rather than by
    # walking the tar block chain, because that chain can desynchronise before reaching it -
    # Entities.xml is always the last entry - while the bytes themselves are still present
    # right where the archive placed them. Latin-1 maps every byte to exactly one character
    # and back, so this search never alters or loses a byte; it only locates the range to
    # decode as UTF-8 afterwards.
    $entities = $null
    if ($Bytes.Length -gt 0) {
        $fullText = $latin1.GetString($Bytes)
        $startIndex = $fullText.IndexOf('<?xml')
        if ($startIndex -lt 0) {
            $startIndex = $fullText.IndexOf('<Response')
        }
        if ($startIndex -ge 0) {
            $endMarker = '</Response>'
            $endIndex = $fullText.LastIndexOf($endMarker)
            if ($endIndex -ge $startIndex) {
                $endIndex = $endIndex + $endMarker.Length
                $entitiesBytes = $Bytes[$startIndex..($endIndex - 1)]
                $entitiesText = [System.Text.Encoding]::UTF8.GetString($entitiesBytes)
                try {
                    $entities = [xml]$entitiesText
                }
                catch {
                    Write-Warning "ConvertFrom-SfosArchive found an Entities.xml block but could not parse it as XML: $($_.Exception.Message)"
                }
            }
        }
    }

    # The tar block chain is walked separately, purely to recover the individual files. A
    # 512-byte block that is entirely zero marks a clean end of archive, not a break.
    $files = [System.Collections.Generic.List[object]]::new()
    $truncated = $false
    $truncatedAfter = $null
    $lastGoodName = $null
    $position = 0

    while (($position + 512) -le $Bytes.Length) {
        $header = $Bytes[$position..($position + 511)]

        $isZeroBlock = $true
        for ($i = 0; $i -lt 512; $i++) {
            if ($header[$i] -ne 0) {
                $isZeroBlock = $false
                break
            }
        }
        if ($isZeroBlock) {
            break
        }

        $name = $ascii.GetString($header[0..99]).TrimEnd([char]0)
        $typeFlag = [char]$header[156]

        $sizeText = $ascii.GetString($header[124..135]).Trim([char]0, ' ')
        $size = -1
        if ($sizeText) {
            try { $size = [Convert]::ToInt64($sizeText, 8) } catch { $size = -1 }
        }
        else {
            $size = 0
        }

        $checksumText = $ascii.GetString($header[148..155]).Trim([char]0, ' ')
        $expectedChecksum = -1
        if ($checksumText) {
            try { $expectedChecksum = [Convert]::ToInt64($checksumText, 8) } catch { $expectedChecksum = -1 }
        }

        # The recorded checksum treats its own 8-byte field as ASCII spaces while summing
        # every other byte of the header - this is what a double-encoded name field throws
        # out of alignment, which is exactly the corruption this cmdlet is built to detect.
        $actualChecksum = 0
        for ($i = 0; $i -lt 512; $i++) {
            if ($i -ge 148 -and $i -lt 156) {
                $actualChecksum += 32
            }
            else {
                $actualChecksum += $header[$i]
            }
        }

        $headerValid = ($size -ge 0) -and ($expectedChecksum -ge 0) -and ($actualChecksum -eq $expectedChecksum)

        if ($headerValid) {
            $dataStart = $position + 512
            if (($dataStart + $size) -gt $Bytes.Length) {
                $headerValid = $false
            }
        }

        if (-not $headerValid) {
            $truncated = $true
            $truncatedAfter = $lastGoodName
            if ($truncatedAfter) {
                Write-Warning "ConvertFrom-SfosArchive: the archive's internal structure could not be read past the entry after '$truncatedAfter' - the firewall produced a malformed tar header there (commonly caused by non-ASCII characters in an object's stored name). Returning every file read successfully before that point; Entities.xml metadata is unaffected."
            }
            else {
                Write-Warning 'ConvertFrom-SfosArchive: the archive starts with a malformed tar header and no file could be read from it. Entities.xml metadata is unaffected.'
            }
            break
        }

        $dataStart = $position + 512
        if ($typeFlag -eq '0' -or $typeFlag -eq [char]0) {
            if ($size -eq 0) {
                $content = [byte[]]@()
            }
            else {
                $content = $Bytes[$dataStart..($dataStart + $size - 1)]
            }
            $files.Add([PSCustomObject]@{ Name = $name; Bytes = $content })
        }

        $lastGoodName = $name
        $dataBlocks = [Math]::Ceiling($size / 512.0)
        $position = $dataStart + ([int64]$dataBlocks * 512)
    }

    if ($ExtractTo) {
        if (-not (Test-Path -LiteralPath $ExtractTo)) {
            New-Item -ItemType Directory -Path $ExtractTo -Force | Out-Null
        }
        $extractRoot = (Resolve-Path -LiteralPath $ExtractTo).ProviderPath

        foreach ($file in $files) {
            $relative = $file.Name -replace '^\./', ''
            $targetPath = [System.IO.Path]::GetFullPath((Join-Path -Path $extractRoot -ChildPath $relative))

            # Refuse to write outside -ExtractTo: a stored name containing '..' would
            # otherwise be able to place a file anywhere the process can write.
            if (-not $targetPath.StartsWith($extractRoot, [StringComparison]::OrdinalIgnoreCase)) {
                Write-Warning "ConvertFrom-SfosArchive: skipped extracting '$($file.Name)' because it resolves outside -ExtractTo."
                continue
            }

            $targetDir = Split-Path -Path $targetPath -Parent
            if ($targetDir -and -not (Test-Path -LiteralPath $targetDir)) {
                New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
            }
            [System.IO.File]::WriteAllBytes($targetPath, $file.Bytes)
            $file | Add-Member -MemberType NoteProperty -Name 'Path' -Value $targetPath -Force
        }
    }

    return [PSCustomObject]@{
        Entities       = $entities
        Files          = $files.ToArray()
        Truncated      = $truncated
        TruncatedAfter = $truncatedAfter
    }
}

#endregion

#region CLI Console

<#
.SYNOPSIS
    Sends one raw command to the appliance's CLI console. Internal helper, not exported.

.DESCRIPTION
    Posts a single cmd/cmdType pair to the TelnetServlet that drives the appliance's own
    text console (the "Console" entry of the web admin interface), and checks the response
    for the two ways that servlet refuses a request: the web admin login page in place of an
    answer, and a JSON body reporting the console session as expired. Both are turned into a
    clear error instead of being left for the caller to notice on its own.

.PARAMETER CliSession
    Required. The console session context returned by Connect-SfosCliConsole.

.PARAMETER Cmd
    Required. The cmd form field: either the literal text to send, or the payload that goes
    with a named key (a letter for CTRL, a number for F). Empty for keys that need no
    payload.

.PARAMETER CmdType
    Required. The cmdType form field identifying what kind of input Cmd carries. Empty means
    Cmd is printable text.
#>
function Send-SfosCliRawCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$CliSession,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Cmd,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$CmdType
    )

    $epochMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $body = 'cmd=' + [uri]::EscapeDataString($Cmd) + '&cmdType=' + [uri]::EscapeDataString($CmdType) + '&__RequestType=ajax&t=' + $epochMs

    $invokeParams = @{
        Uri         = "$($CliSession.BaseUri)/webconsole/servlet/TelnetServlet"
        Method      = 'Post'
        Body        = $body
        ContentType = 'application/x-www-form-urlencoded; charset=UTF-8'
        WebSession  = $CliSession.WebSession
        Headers     = @{
            'X-Requested-With' = 'XMLHttpRequest'
            'X-CSRF-Token'     = $CliSession.Csrf
            'Referer'          = "$($CliSession.BaseUri)/webconsole/webpages/console.jsp"
            'Origin'           = $CliSession.BaseUri
        }
        TimeoutSec  = 30
        ErrorAction = 'Stop'
    }

    $response = Invoke-SfosCliWebRequest -InvokeParams $invokeParams -SkipCertificateCheck ([bool]$CliSession.SkipCertificateCheck)

    $content = [string]$response.Content
    if ($content -match 'loginstylesheet') {
        throw "The Sophos Firewall CLI console rejected this request. Only the 'admin' and 'support' accounts can open the appliance console; reconnect with one of those accounts."
    }
    if ($content.Trim() -eq '{"status":"Session Expired"}') {
        throw 'The Sophos Firewall CLI console session is no longer active. Open a new one with Connect-SfosCliConsole.'
    }
}

<#
.SYNOPSIS
    Reads one chunk of pending output from the appliance's CLI console. Internal helper, not
    exported.

.DESCRIPTION
    Issues a single long-polling request to the RefreshServlet that feeds the appliance's
    text console, strips the filler character the servlet pads its response with, and
    returns the remaining text unchanged. A request that runs past -TimeoutSeconds without
    the appliance having anything to send is not an error; it returns an empty string so the
    caller can poll again.

.PARAMETER CliSession
    Required. The console session context returned by Connect-SfosCliConsole.

.PARAMETER TimeoutSeconds
    Required. How long this one request is allowed to wait for output before being treated
    as "nothing yet".
#>
function Receive-SfosCliRawChunk {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$CliSession,

        [Parameter(Mandatory)]
        [int]$TimeoutSeconds
    )

    $epochMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $invokeParams = @{
        Uri         = "$($CliSession.BaseUri)/webconsole/servlet/RefreshServlet?__RequestType=ajax&t=$epochMs"
        Method      = 'Get'
        WebSession  = $CliSession.WebSession
        Headers     = @{
            'X-Requested-With' = 'XMLHttpRequest'
            'X-CSRF-Token'     = $CliSession.Csrf
            'Referer'          = "$($CliSession.BaseUri)/webconsole/webpages/console.jsp"
            'Origin'           = $CliSession.BaseUri
        }
        TimeoutSec  = $TimeoutSeconds
        ErrorAction = 'Stop'
    }

    try {
        $response = Invoke-SfosCliWebRequest -InvokeParams $invokeParams -SkipCertificateCheck ([bool]$CliSession.SkipCertificateCheck)
    }
    catch {
        # RefreshServlet is a long poll: it legitimately holds the connection open until
        # output is available, and running past -TimeoutSeconds while the console is idle
        # means "nothing yet", not a failure. PS 5.1 reports that as a WebException with
        # Status Timeout; PS 7 reports it as a cancellation somewhere in the exception chain.
        # Anything else - a refused connection, a DNS failure - still has to surface.
        $webEx = $_.Exception -as [System.Net.WebException]
        if ($webEx -and $webEx.Status -eq [System.Net.WebExceptionStatus]::Timeout) {
            return ''
        }
        $current = $_.Exception
        while ($current) {
            if ($current -is [System.OperationCanceledException] -or $current.Message -match 'time.?out') {
                return ''
            }
            $current = $current.InnerException
        }
        throw
    }

    $content = [string]$response.Content
    if (-not $content) {
        return ''
    }
    if ($content.Trim() -eq '{"status":"Session Expired"}') {
        throw 'The Sophos Firewall CLI console session is no longer active. Open a new one with Connect-SfosCliConsole.'
    }

    # The servlet pads its response with U+0001; everything else - including ANSI cursor
    # sequences such as Esc[H and Esc[J - is passed through unchanged.
    return $content.Replace([string][char]1, '')
}

<#
.SYNOPSIS
    Sends one HTTP request for the CLI console servlets, with the shared certificate
    handling. Internal helper, not exported.

.DESCRIPTION
    Adds -UseBasicParsing on PowerShell 5.1, and applies -SkipCertificateCheck the same way
    Invoke-SfosApi and Invoke-SfosWebAdminRequest do: a temporary, lock-protected
    ServicePointManager callback on PowerShell 5.1, restored before returning, or the native
    -SkipCertificateCheck parameter on PowerShell 7 and later.

.PARAMETER InvokeParams
    Required. Parameters to splat into Invoke-WebRequest.

.PARAMETER SkipCertificateCheck
    Required. Whether to accept the firewall's certificate without validating it.
#>
function Invoke-SfosCliWebRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$InvokeParams,

        [Parameter(Mandatory)]
        [bool]$SkipCertificateCheck
    )

    if ($PSVersionTable.PSVersion.Major -le 5) {
        $InvokeParams['UseBasicParsing'] = $true
    }

    $savedCertCallback = $null
    $certCallbackChanged = $false
    $certLockTaken = $false

    if ($SkipCertificateCheck) {
        if ($PSVersionTable.PSVersion.Major -le 5) {
            # Shares Invoke-SfosApi's own process-wide lock: both guard the same static
            # ServicePointManager callback.
            [System.Threading.Monitor]::Enter($script:CertCallbackLock)
            $certLockTaken = $true
            $savedCertCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
            $certCallbackChanged = $true
            [Net.ServicePointManager]::ServerCertificateValidationCallback = [SfosCertBypass]::Callback
        }
        else {
            $InvokeParams['SkipCertificateCheck'] = $true
        }
    }

    try {
        return Invoke-WebRequest @InvokeParams
    }
    finally {
        if ($certCallbackChanged) {
            [Net.ServicePointManager]::ServerCertificateValidationCallback = $savedCertCallback
        }
        if ($certLockTaken) {
            [System.Threading.Monitor]::Exit($script:CertCallbackLock)
        }
    }
}

<#
.SYNOPSIS
    Opens a session on the Sophos Firewall's appliance CLI console and returns its context.

.DESCRIPTION
    Opens a session on the appliance's own text console - the same console reached through
    the web admin interface's "Console" entry - by driving the servlets behind that screen.
    This is an undocumented, firmware-bound path, separate from the XML management API and
    the web admin interface, for CLI-only actions with no XML API equivalent; only the
    'admin' and 'support' accounts can open it, every other account is turned away. The
    console re-prompts for the account password once the session opens, which this cmdlet
    answers itself, and returns a session already sitting at the console's first screen.
    Close it with Disconnect-SfosCliConsole once done - every key sent through it reaches
    the live console exactly as if typed at a physical terminal, including entries that
    reboot or shut down the appliance with no further confirmation prompt.

.PARAMETER Firewall
    Optional. Host name or IP address of the firewall. If omitted, the value from the current
    connection is used.

.PARAMETER Port
    Optional. TCP port of the management interface, usually 4444. If omitted, the value from
    the current connection is used.

.PARAMETER Username
    Optional. Account to authenticate with. Must be 'admin' or 'support' - the console
    refuses every other account. If omitted, the value from the current connection is used.

.PARAMETER Password
    Optional. Password for that account, as a SecureString. If omitted, the value from the
    current connection is used. The console asks for this same password a second time once
    the session opens; this cmdlet supplies it automatically.

.PARAMETER SkipCertificateCheck
    Optional. Accepts the firewall certificate without validating it. Use this only for
    appliances that still present a self-signed certificate. If omitted, the certificate is
    validated.

.PARAMETER Session
    Optional. A session object from Connect-SfosFirewall, or the name of a session that was
    registered with Connect-SfosFirewall -Name. Use it to address a specific firewall when
    working with more than one at a time. Any connection parameter passed explicitly still
    takes precedence. If omitted, the stored default connection is used.

.PARAMETER AcceptLoginDisclaimer
    Optional. Confirms a login disclaimer configured on the appliance, on behalf of the
    account logging in. Without this switch, opening the console on an appliance that shows a
    login disclaimer fails with an error describing the disclaimer.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.Management.Automation.PSCustomObject. The console session, with the properties
    BaseUri, WebSession, Csrf, SkipCertificateCheck and Banner. Pass it to Send-SfosCliConsoleInput,
    Receive-SfosCliConsoleOutput and Disconnect-SfosCliConsole.

.NOTES
    The console session stays open on the appliance until it is closed with
    Disconnect-SfosCliConsole or the firewall drops it on its own - always close a session
    you opened.

.EXAMPLE
    $cli = Connect-SfosCliConsole -Firewall '192.0.2.10' -Port 4444 -Username 'admin' -Password $securePw -SkipCertificateCheck
    $cli.Banner
    Disconnect-SfosCliConsole -CliSession $cli

    Opens the console, shows its first screen, and closes the session again.

.EXAMPLE
    $cli = Connect-SfosCliConsole -Session 'fw1'

    Opens the console using a connection registered earlier with Connect-SfosFirewall -Name 'fw1'.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Send-SfosCliConsoleInput

.LINK
    Receive-SfosCliConsoleOutput

.LINK
    Disconnect-SfosCliConsole
#>
function Connect-SfosCliConsole {
    # PSUseShouldProcessForStateChangingFunctions is suppressed on purpose, matching
    # Connect-SfosWebAdmin's own reasoning: this performs a login and returns a session
    # context in this process. Opening the console does place a session on the appliance,
    # but there is no meaningful choice for ShouldProcess to confirm - the whole point of the
    # call is to open exactly that session.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [string]$Firewall,
        [int]$Port,
        [string]$Username,
        [SecureString]$Password,
        [switch]$SkipCertificateCheck,
        [object]$Session,

        [switch]$AcceptLoginDisclaimer
    )

    $params = Resolve-SfosParameters -BoundParameters $PSBoundParameters

    $webAdmin = Connect-SfosWebAdmin -Firewall $params.Firewall -Port $params.Port `
        -Username $params.Username -Password $params.Password `
        -SkipCertificateCheck:([bool]$params.SkipCertificateCheck) -AcceptLoginDisclaimer:$AcceptLoginDisclaimer

    $invokeParams = @{
        Uri         = "$($webAdmin.BaseUri)/webconsole/webpages/console.jsp?csrf=$($webAdmin.Csrf)"
        Method      = 'Get'
        WebSession  = $webAdmin.WebSession
        Headers     = @{
            'Referer' = "$($webAdmin.BaseUri)/webconsole/webpages/index.jsp"
        }
        TimeoutSec  = 30
        ErrorAction = 'Stop'
    }

    try {
        $pageResponse = Invoke-SfosCliWebRequest -InvokeParams $invokeParams -SkipCertificateCheck ([bool]$webAdmin.SkipCertificateCheck)
    }
    catch {
        throw "Could not open the Sophos Firewall CLI console page on $($webAdmin.BaseUri): $($_.Exception.Message)"
    }

    $csrfMatch = [regex]::Match($pageResponse.Content, 'c\$rFt0k3n\s*=\s*''([^'']+)''')
    if (-not $csrfMatch.Success) {
        throw "Could not read the CLI console token from the Sophos Firewall CLI console page on $($webAdmin.BaseUri). The console interface may have changed."
    }

    $cliSession = [PSCustomObject]@{
        BaseUri              = $webAdmin.BaseUri
        WebSession           = $webAdmin.WebSession
        Csrf                 = $csrfMatch.Groups[1].Value
        SkipCertificateCheck = [bool]$webAdmin.SkipCertificateCheck
    }
    $cliSession.PSObject.TypeNames.Insert(0, 'SophosFirewall.CliSession')

    $plainPassword = $null
    $passwordBstr = [IntPtr]::Zero
    $banner = $null

    try {
        Send-SfosCliRawCommand -CliSession $cliSession -Cmd '' -CmdType 'ONLOAD'
        Send-SfosCliConsoleInput -CliSession $cliSession -Key 'Enter'
        Receive-SfosCliConsoleOutput -CliSession $cliSession -Until 'Password' | Out-Null

        $passwordBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($params.Password)
        $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordBstr)
        Send-SfosCliConsoleInput -CliSession $cliSession -Text $plainPassword
        Send-SfosCliConsoleInput -CliSession $cliSession -Key 'Enter'

        $banner = Receive-SfosCliConsoleOutput -CliSession $cliSession
    }
    finally {
        if ($passwordBstr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordBstr)
        }
        $plainPassword = $null
    }

    $cliSession | Add-Member -MemberType NoteProperty -Name 'Banner' -Value $banner -Force
    return $cliSession
}

<#
.SYNOPSIS
    Sends one piece of input to an open Sophos Firewall CLI console session.

.DESCRIPTION
    Delivers one input action to the console session opened by Connect-SfosCliConsole - a
    string of printable text sent as a single action, or a fixed named console key - and
    applies it immediately, exactly as if typed at a physical terminal. Nothing is returned;
    the effect is only visible through Receive-SfosCliConsoleOutput. Because the session sits
    at a live menu-driven console, sending an unverified entry can trigger a destructive
    action, such as a reboot or shutdown, with no further confirmation.

.PARAMETER CliSession
    Required. The console session context returned by Connect-SfosCliConsole.

.PARAMETER Text
    Required in this parameter set. Printable text to send, delivered as one action. Use
    this for menu choices, command lines and free-text answers such as a password prompt.

.PARAMETER Key
    Required in this parameter set. One of a fixed set of named console keys: Enter,
    Backspace, Tab, Delete, Home, End, LeftArrow, RightArrow, UpArrow, DownArrow, Escape or
    Break.

.PARAMETER Control
    Required in this parameter set. A single letter to send as a Ctrl combination, for
    example 'c' for Ctrl+C.

.PARAMETER Function
    Required in this parameter set. A function key number from 1 to 12.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    None.

.EXAMPLE
    Send-SfosCliConsoleInput -CliSession $cli -Text '1'

    Chooses menu entry 1 at the console's current screen.

.EXAMPLE
    Send-SfosCliConsoleInput -CliSession $cli -Key 'Enter'

    Sends Enter to the console.

.EXAMPLE
    Send-SfosCliConsoleInput -CliSession $cli -Control 'c'

    Sends Ctrl+C to interrupt whatever the console is currently doing.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Connect-SfosCliConsole

.LINK
    Receive-SfosCliConsoleOutput
#>
function Send-SfosCliConsoleInput {
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$CliSession,

        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [string]$Text,

        [Parameter(Mandatory, ParameterSetName = 'Key')]
        [ValidateSet('Enter', 'Backspace', 'Tab', 'Delete', 'Home', 'End', 'LeftArrow', 'RightArrow', 'UpArrow', 'DownArrow', 'Escape', 'Break')]
        [string]$Key,

        [Parameter(Mandatory, ParameterSetName = 'Control')]
        [char]$Control,

        [Parameter(Mandatory, ParameterSetName = 'Function')]
        [ValidateRange(1, 12)]
        [int]$Function
    )

    $cmd = ''
    $cmdType = ''

    switch ($PSCmdlet.ParameterSetName) {
        'Text' {
            $cmd = $Text
        }
        'Key' {
            $keyCmdType = @{
                Enter      = '13'
                Backspace  = '8'
                Tab        = '9'
                LeftArrow  = '37'
                UpArrow    = '38'
                RightArrow = '39'
                DownArrow  = '40'
                Delete     = 'DEL'
                Home       = 'HOME'
                End        = 'END'
                Escape     = '27'
                Break      = 'IP'
            }
            $cmdType = $keyCmdType[$Key]
        }
        'Control' {
            $cmd = [string]$Control
            $cmdType = 'CTRL'
        }
        'Function' {
            $cmd = [string]$Function
            $cmdType = 'F'
        }
    }

    Send-SfosCliRawCommand -CliSession $CliSession -Cmd $cmd -CmdType $cmdType
}

<#
.SYNOPSIS
    Collects pending output from an open Sophos Firewall CLI console session.

.DESCRIPTION
    Polls the console session opened by Connect-SfosCliConsole for text the appliance has
    produced since the last read, and returns it as a single string with filler characters
    removed. Without -Until, polling stops once two polls in a row return nothing new; with
    -Until, polling continues until the collected text matches the given pattern, the
    reliable way to wait for a specific prompt (for example the main menu). A poll that
    times out while the console is idle is not an error and is retried automatically.

.PARAMETER CliSession
    Required. The console session context returned by Connect-SfosCliConsole.

.PARAMETER TimeoutSeconds
    Optional. How long a single poll is allowed to wait for output before being retried.
    Default 60.

.PARAMETER Until
    Optional. A regular expression. Polling stops as soon as the text collected so far
    matches it. If omitted, polling stops after two consecutive polls return nothing new.

.PARAMETER Quiet
    Optional. Suppresses the verbose message this cmdlet writes for each chunk of output it
    receives while collecting.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    System.String. The output collected during this call.

.NOTES
    Supplying -Until together with a pattern that never appears keeps this cmdlet waiting
    indefinitely - choose the pattern carefully.

.EXAMPLE
    Receive-SfosCliConsoleOutput -CliSession $cli -Until 'console\x3E\s*$'

    Waits for the console's main prompt to reappear and returns everything printed until
    then. The prompt character itself is written as the escape sequence \x3E rather than as
    a literal angle bracket, which the help renderer would otherwise drop together with the
    rest of the line.

.EXAMPLE
    Receive-SfosCliConsoleOutput -CliSession $cli -TimeoutSeconds 20

    Collects whatever the console has already produced, using a shorter per-poll wait.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Connect-SfosCliConsole

.LINK
    Send-SfosCliConsoleInput
#>
function Receive-SfosCliConsoleOutput {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$CliSession,

        [int]$TimeoutSeconds = 60,

        [string]$Until,

        [switch]$Quiet
    )

    $collected = ''
    $emptyStreak = 0

    while ($true) {
        $chunk = Receive-SfosCliRawChunk -CliSession $CliSession -TimeoutSeconds $TimeoutSeconds

        if ($chunk) {
            $collected += $chunk
            $emptyStreak = 0
            if (-not $Quiet) {
                Write-Verbose "Sophos Firewall CLI console output: $chunk"
            }
            if ($Until -and $collected -match $Until) {
                break
            }
        }
        elseif (-not $Until) {
            $emptyStreak++
            if ($emptyStreak -ge 2) {
                break
            }
        }
    }

    return $collected
}

<#
.SYNOPSIS
    Closes a Sophos Firewall CLI console session.

.DESCRIPTION
    Sends the console's own close action so the session opened by Connect-SfosCliConsole is
    released on the appliance, rather than left open until the appliance drops it on its
    own. Call this once done with a console session; leaving it open ties up one of the
    appliance's console sessions for no reason. Closing a session that is already gone - for
    example because the appliance already dropped it - does not throw.

.PARAMETER CliSession
    Required. The console session context returned by Connect-SfosCliConsole.

.INPUTS
    None. This cmdlet does not accept pipeline input.

.OUTPUTS
    None.

.EXAMPLE
    Disconnect-SfosCliConsole -CliSession $cli

    Closes the console session.

.LINK
    https://docs.sophos.com/nsg/sophos-firewall/22.0/api/

.LINK
    Connect-SfosCliConsole
#>
function Disconnect-SfosCliConsole {
    # PSUseShouldProcessForStateChangingFunctions is suppressed on purpose, matching
    # Disconnect-SfosFirewall's own reasoning: closing a console session has exactly one
    # outcome and no meaningful choice for ShouldProcess to confirm, and this cmdlet must
    # succeed silently even when there is nothing left on the appliance to close.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [PSCustomObject]$CliSession
    )

    try {
        Send-SfosCliRawCommand -CliSession $CliSession -Cmd '' -CmdType 'CLOSE'
    }
    catch {
        Write-Verbose "Sophos Firewall CLI console session could not be closed cleanly, it may already be gone: $($_.Exception.Message)"
    }
}

#endregion

#region Module Exports

Export-ModuleMember -Function @(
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

#endregion
