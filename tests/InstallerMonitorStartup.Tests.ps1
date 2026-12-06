$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path -Parent $PSScriptRoot) 'Install-WindgrassBPA.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'The installer has PowerShell syntax errors.' }
$text = $ast.Extent.Text
$preflightStart = $text.IndexOf("`$runKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'")
$preflightEnd = $text.IndexOf('if (Test-Path -LiteralPath "$env:SystemRoot\System32\inetsrv\config\applicationHost.config")', $preflightStart)
$writeStart = $text.IndexOf("    New-ItemProperty -LiteralPath `$runKey -Name 'WindgrassBPAServiceMonitor'", $preflightEnd)
$writeEnd = $text.IndexOf('    Write-Host "Service monitor installed at', $writeStart)
if ($preflightStart -lt 0 -or $preflightEnd -lt 0 -or $writeStart -lt 0 -or $writeEnd -lt 0) {
    throw 'Could not locate monitor startup preflight and registration.'
}
$key = 'HKCU:\Software\WindgrassBPA-Installer-Test-' + [guid]::NewGuid().ToString('N')
$preflight = $text.Substring($preflightStart, $preflightEnd - $preflightStart).
    Replace('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', $key)
$registration = $text.Substring($writeStart, $writeEnd - $writeStart)
$installPath = Join-Path $env:TEMP 'WindgrassBPA test install'
try {
    New-Item -Path $key -ErrorAction Stop | Out-Null
    New-ItemProperty -LiteralPath $key -Name 'Unrelated' -Value 'preserve' -PropertyType String | Out-Null
    foreach ($oldValue in @($null, '"C:\Old Install\monitor\WindgrassBPA-Monitor.exe"', 'unrelated previous command')) {
        if ($null -ne $oldValue) {
            New-ItemProperty -LiteralPath $key -Name 'WindgrassBPAServiceMonitor' -Value $oldValue -PropertyType String -Force | Out-Null
        }
        . ([scriptblock]::Create($preflight))
        . ([scriptblock]::Create($registration))
        $actual = Get-ItemProperty -LiteralPath $key
        $expected = '"' + (Join-Path $installPath 'monitor\WindgrassBPA-Monitor.exe') + '"'
        if ($actual.WindgrassBPAServiceMonitor -cne $expected -or $actual.Unrelated -cne 'preserve') {
            throw 'The installer did not update only its own monitor startup entry.'
        }
    }
    New-ItemProperty -LiteralPath $key -Name 'WindgrassBPAServiceMonitor' -Value ([byte[]](1, 2)) -PropertyType Binary -Force | Out-Null
    . ([scriptblock]::Create($preflight))
    . ([scriptblock]::Create($registration))
    $item = Get-Item -LiteralPath $key
    if ($item.GetValueKind('WindgrassBPAServiceMonitor') -ne [Microsoft.Win32.RegistryValueKind]::String -or
        $item.GetValue('WindgrassBPAServiceMonitor') -cne $expected) {
        throw 'The monitor startup entry was not replaced with the correct string value.'
    }
    Write-Host 'Passed monitor startup creation, overwrite, and unrelated-entry preservation.'
}
finally {
    if (Test-Path -LiteralPath $key) { Remove-Item -LiteralPath $key -Force }
}
