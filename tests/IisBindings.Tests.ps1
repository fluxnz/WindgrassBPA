$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path -Parent $PSScriptRoot) 'Setup-IIS.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'IIS setup has PowerShell syntax errors.' }
$text = $ast.Extent.Text
$environmentStart = $text.IndexOf('    $environmentSettings = @(')
$environmentEnd = $text.IndexOf('    if ($SetupGroupSid)', $environmentStart)
$start = $text.IndexOf('    if ($CertificateThumbprint) {', $text.IndexOf('    $aclOutput ='))
$end = $text.IndexOf('    Set-WebConfigurationProperty', $start)
if ($environmentStart -lt 0 -or $environmentEnd -lt 0 -or $start -lt 0 -or $end -lt 0) {
    throw 'Could not locate IIS environment or binding configuration.'
}
$environment = [scriptblock]::Create($text.Substring($environmentStart, $environmentEnd - $environmentStart))
$bindings = [scriptblock]::Create($text.Substring($start, $end - $start))

function New-Website {
    param($Name, $PhysicalPath, $ApplicationPool, $IPAddress, $Port, $HostHeader, [switch]$Ssl)
    $script:created = [pscustomobject]@{ Address = $IPAddress; Port = $Port; Host = $HostHeader; Ssl = [bool]$Ssl }
}
function Stop-Website { param($Name) }
function New-WebBinding { throw 'A second binding must not be created.' }
function Set-WebBinding {
    param($Name, $BindingInformation, $PropertyName, $Value)
    $script:sslFlags = @($BindingInformation, $PropertyName, $Value)
}
function Get-WebBinding {
    param($Name, $Protocol)
    $item = [pscustomobject]@{ bindingInformation = "*:$Port`:$HostName" }
    $item | Add-Member -MemberType ScriptMethod -Name AddSslCertificate -Value {
        param($Thumbprint, $Store)
        $script:certificate = @($Thumbprint, $Store)
    }
    return $item
}

$SiteName = 'WindgrassBPA'
$InstallPath = 'C:\inetpub\WindgrassBPA'
$HostName = 'ad.example.test'
$Port = 8080
foreach ($remote in @($false, $true)) {
    foreach ($https in @($false, $true)) {
        $AllowRemote = [switch]$remote
        $CertificateThumbprint = if ($https) { 'TESTCERTIFICATE' } else { '' }
        $script:created = $null
        $script:sslFlags = $null
        $script:certificate = $null
        . $environment
        $loopback = @($environmentSettings | Where-Object Name -eq 'WindgrassBPA__LoopbackOnly')
        if ($loopback.Count -ne 1 -or [bool]::Parse($loopback[0].Value) -ne -not $remote) {
            throw 'The application loopback restriction does not match the remote access option.'
        }
        . $bindings
        if ($script:created.Address -ne '*' -or $script:created.Port -ne $Port -or
            $script:created.Host -ne $HostName -or $script:created.Ssl -ne $https) {
            throw 'The IIS site did not receive the expected All Unassigned binding.'
        }
        if ($https -and ($script:sslFlags[0] -ne "*:$Port`:$HostName" -or
            $script:sslFlags[1] -ne 'sslFlags' -or $script:sslFlags[2] -ne 1 -or
            $script:certificate[0] -ne $CertificateThumbprint -or $script:certificate[1] -ne 'My')) {
            throw 'The HTTPS wildcard binding did not receive its SNI certificate.'
        }
    }
}
Write-Host 'Passed All Unassigned binding, certificate, and remote-access configuration checks.'
