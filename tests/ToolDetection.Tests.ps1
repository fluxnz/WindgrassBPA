$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$assemblyPath = Join-Path $root 'WindgrassBPA.Discovery\bin\Debug\net10.0\WindgrassBPA.Discovery.dll'
$assembly = [Reflection.Assembly]::LoadFrom($assemblyPath)
$type = $assembly.GetType('WindgrassBPA.Discovery.PowerShell.ToolScripts', $true)
$flags = [Reflection.BindingFlags]'Public,NonPublic,Static'
$prefix = $type.GetField('ModulePath', $flags).GetRawConstantValue()
$import = $type.GetField('GroupPolicyImport', $flags).GetRawConstantValue()
$availability = $type.GetField('Availability', $flags).GetRawConstantValue()
$extendedType = $assembly.GetType('WindgrassBPA.Discovery.PowerShell.ExtendedScripts', $true)
$analysis = $extendedType.GetField('GroupPolicyAnalysis', $flags).GetValue($null)
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($prefix + $analysis, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Group Policy analysis script failed to parse: $($parseErrors -join '; ')" }
$oldRoot = $env:SystemRoot
$oldPath = $env:PSModulePath
$oldExecutablePath = $env:PATH
$oldTools = $env:WindgrassBPA_TOOLS_DIR
$script:npcapRunning = $false
function Get-Service {
    param($Name, $ErrorAction)
    if ($Name -eq 'npcap' -and $script:npcapRunning) { return [pscustomobject]@{ Status = 'Running' } }
}
$temporary = Join-Path ([IO.Path]::GetTempPath()) ("WindgrassBPA-tool-test-" + [guid]::NewGuid().ToString('N'))
try {
    $moduleRoot = Join-Path $temporary 'System32\WindowsPowerShell\v1.0\Modules'
    New-Item -ItemType Directory -Path $moduleRoot -Force | Out-Null
    $env:SystemRoot = $temporary
    $env:PSModulePath = $moduleRoot
    $env:WindgrassBPA_TOOLS_DIR = Join-Path $temporary 'tools'
    $systemNmap = Join-Path $temporary 'system-nmap'
    New-Item -ItemType Directory -Path $systemNmap -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $systemNmap 'nmap.exe') -Value 'not the bundled Nmap'
    $env:PATH = "$systemNmap;$oldExecutablePath"
    . ([scriptblock]::Create($prefix + $import))
    $before = @((& ([scriptblock]::Create($prefix + $availability))) | ConvertFrom-Json)
    $nmapStatus = $before | Where-Object Name -eq 'nmap'
    if (($before | Where-Object Name -eq 'Npcap').Type -ne 'Optional - unavailable') {
        throw 'Missing Npcap must be reported as optional and unavailable.'
    }
    $npcapDir = Join-Path $temporary $(if ([Environment]::Is64BitOperatingSystem) { 'SysWOW64\Npcap' } else { 'System32\Npcap' })
    New-Item -ItemType Directory -Path $npcapDir -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $npcapDir 'wpcap.dll') -Value 'test'
    $script:npcapRunning = $true
    $partialNpcap = @((& ([scriptblock]::Create($prefix + $availability))) | ConvertFrom-Json) | Where-Object Name -eq 'Npcap'
    if ($partialNpcap.Type -ne 'Optional - unavailable' -or $partialNpcap.Detail -notmatch 'libraries were not found') {
        throw 'An installed service without both Nmap-compatible libraries must not report Npcap as available.'
    }
    Set-Content -LiteralPath (Join-Path $npcapDir 'Packet.dll') -Value 'test'
    $npcapStatus = @((& ([scriptblock]::Create($prefix + $availability))) | ConvertFrom-Json) | Where-Object Name -eq 'Npcap'
    if ($npcapStatus.Type -ne 'Optional - available' -or $npcapStatus.Detail -notmatch 'Running') {
        throw 'Npcap service and matching 32-bit libraries must be detected.'
    }
    if ($nmapStatus.Type -ne 'Optional - unavailable' -or $nmapStatus.Detail -notmatch 'Bundled Nmap is missing') {
        throw 'A PATH Nmap must not satisfy the bundled tool check.'
    }
    $bundled = Join-Path $env:WindgrassBPA_TOOLS_DIR 'nmap'
    New-Item -ItemType Directory -Path $bundled -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $bundled 'nmap.exe') -Value 'bundled placeholder'
    $withBundle = @((& ([scriptblock]::Create($prefix + $availability))) | ConvertFrom-Json)
    if (($withBundle | Where-Object Name -eq 'nmap').Type -ne 'Optional - available') {
        throw 'The bundled Nmap was not detected.'
    }
    if (($before | Where-Object Name -eq 'Group Policy PowerShell module (GPMC)').Type -ne 'Optional - unavailable') {
        throw 'Missing GroupPolicy was not reported by the tool check.'
    }
    try {
        Import-WindgrassGroupPolicy
        throw 'A missing GroupPolicy module was reported as available.'
    } catch {
        if ($_.Exception.Message -notlike '*was not found*') { throw }
    }
    $module = Join-Path $moduleRoot 'GroupPolicy'
    New-Item -ItemType Directory -Path $module -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $module 'GroupPolicy.psd1') -Value "@{ RootModule='GroupPolicy.psm1'; ModuleVersion='1.0'; GUID='8af9705c-d916-48c0-9cb1-50e1f00b2543'; FunctionsToExport=@('Get-GPOReport') }"
    Set-Content -LiteralPath (Join-Path $module 'GroupPolicy.psm1') -Value "function Get-GPOReport { 'test report' }; Export-ModuleMember -Function Get-GPOReport"
    Import-WindgrassGroupPolicy
    if ((Get-GPOReport) -ne 'test report') { throw 'Newly installed GroupPolicy module was not imported for report use.' }
    $after = @((& ([scriptblock]::Create($prefix + $availability))) | ConvertFrom-Json)
    if (($after | Where-Object Name -eq 'Group Policy PowerShell module (GPMC)').Type -ne 'Optional - available') {
        throw 'Installed GroupPolicy was not reported by the refreshed tool check.'
    }
    Write-Host 'Passed GroupPolicy detection before and after installation without restarting the process.'
}
finally {
    Remove-Module GroupPolicy -ErrorAction SilentlyContinue
    $env:SystemRoot = $oldRoot
    $env:PSModulePath = $oldPath
    $env:PATH = $oldExecutablePath
    $env:WindgrassBPA_TOOLS_DIR = $oldTools
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
