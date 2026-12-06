namespace WindgrassBPA.Discovery.PowerShell;

internal static class ToolScripts
{
    public const string ModulePath = """
if ($env:SystemRoot) {
    $systemTools = Join-Path $env:SystemRoot 'System32'
    if (($env:PATH -split ';') -notcontains $systemTools) { $env:PATH = "$systemTools;$env:PATH" }
    $windowsModules = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules'
    if (Test-Path -LiteralPath $windowsModules) {
        $paths = @($env:PSModulePath -split ';')
        if ($paths -notcontains $windowsModules) { $env:PSModulePath = "$windowsModules;$env:PSModulePath" }
    }
}

""";

    public const string GroupPolicyImport = """
function Import-WindgrassGroupPolicy {
    $manifest = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\GroupPolicy\GroupPolicy.psd1'
    $module = if (Test-Path -LiteralPath $manifest) { $manifest } else {
        Get-Module -ListAvailable -Name GroupPolicy | Select-Object -First 1 -ExpandProperty Path
    }
    if (-not $module) { throw 'The GroupPolicy PowerShell module was not found on the discovery host.' }
    try { Import-Module $module -Global -ErrorAction Stop }
    catch {
        if ($PSVersionTable.PSEdition -ne 'Core') { throw }
        $nativeError = $_.Exception.Message
        try { Import-Module $module -Global -UseWindowsPowerShell -ErrorAction Stop }
        catch { throw "GroupPolicy import failed: $nativeError Windows PowerShell compatibility failed: $($_.Exception.Message)" }
    }
    if (-not (Get-Command Get-GPOReport -ErrorAction SilentlyContinue)) {
        throw 'GroupPolicy loaded but Get-GPOReport is unavailable.'
    }
}

""";

    public const string Availability = GroupPolicyImport + """
$items = @(
    $psStatus = if ($PSVersionTable.PSVersion.Major -ge 7) { 'Required - available' } else { 'Required - unavailable' }
    [pscustomobject]@{Name='PowerShell 7';Type=$psStatus;Detail="Version $($PSVersionTable.PSVersion)";Related='Discovery scripts'}
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        if (-not (Get-Command Get-ADDomain -ErrorAction SilentlyContinue)) { throw 'Get-ADDomain is unavailable.' }
        [pscustomobject]@{Name='Active Directory PowerShell module';Type='Required - available';Detail='Module imported successfully.';Related='Directory discovery'}
    } catch {
        [pscustomobject]@{Name='Active Directory PowerShell module';Type='Required - unavailable';Detail=$_.Exception.Message;Related='Install the Active Directory RSAT tools on the discovery host.'}
    }
    try {
        Import-WindgrassGroupPolicy
        [pscustomobject]@{Name='Group Policy PowerShell module (GPMC)';Type='Optional - available';Detail='Get-GPOReport is available.';Related='Extended Group Policy analysis'}
    } catch {
        [pscustomobject]@{Name='Group Policy PowerShell module (GPMC)';Type='Optional - unavailable';Detail=$_.Exception.Message;Related='Install the Group Policy Management tools on the discovery host, including the PowerShell module.'}
    }
    foreach ($tool in @('repadmin.exe', 'dcdiag.exe')) {
        $command = Get-Command $tool -ErrorAction SilentlyContinue
        $systemPath = Join-Path $env:SystemRoot "System32\$tool"
        $available = $null -ne $command -or (Test-Path -LiteralPath $systemPath)
        $state = if ($available) { 'Optional - available' } else { 'Optional - unavailable' }
        $detail = if ($available) { 'Tool found.' } else { 'Install the Active Directory Domain Services management tools on the discovery host.' }
        [pscustomobject]@{Name=$tool;Type=$state;Detail=$detail;Related='Replication and domain controller diagnostics'}
    }
    $available = $env:WindgrassBPA_TOOLS_DIR -and
        (Test-Path -LiteralPath (Join-Path $env:WindgrassBPA_TOOLS_DIR 'nmap\nmap.exe') -PathType Leaf)
    $state = if ($available) { 'Optional - available' } else { 'Optional - unavailable' }
    $detail = if ($available) { 'Bundled Nmap found.' } else { 'Bundled Nmap is missing; port checks use the built-in TCP fallback and targeted scans are unavailable.' }
    [pscustomobject]@{Name='nmap';Type=$state;Detail=$detail;Related='Compliance port checks'}
    $npcap = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
    $npcapDirectory = Join-Path $env:SystemRoot $(if ([Environment]::Is64BitOperatingSystem) { 'SysWOW64\Npcap' } else { 'System32\Npcap' })
    $npcapLibraries = (Test-Path -LiteralPath (Join-Path $npcapDirectory 'wpcap.dll') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $npcapDirectory 'Packet.dll') -PathType Leaf)
    $state = if ($npcap -and $npcapLibraries) { 'Optional - available' } else { 'Optional - unavailable' }
    $detail = if ($npcap -and $npcapLibraries) { "Installed; driver service status: $($npcap.Status)." }
        elseif ($npcap) { "Driver service status: $($npcap.Status); 32-bit Npcap libraries were not found in $npcapDirectory." }
        else { 'Npcap driver service was not found. Nmap TCP connect scans do not require Npcap.' }
    [pscustomobject]@{Name='Npcap';Type=$state;Detail=$detail;Related='Packet capture (not required for Windgrass TCP connect scans)'}
)
ConvertTo-Json -InputObject $items -Compress -Depth 3
""";
}
