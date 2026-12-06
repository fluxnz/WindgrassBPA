# Shared by Install-WindgrassBPA.ps1 and Set-WindgrassBPAServiceAccount.ps1.
# Configures the identity of the WindgrassBPADiscovery service. Nothing here changes Active Directory;
# the account only needs read rights there (extended checks use read-only queries).

function Test-WorkerAccountName([string]$Account) {
    return $Account -match '^[A-Za-z0-9._-]+\\[A-Za-z0-9._-]+\$?$'
}

function Invoke-WorkerSql([string]$Database, [string]$Command) {
    $connection = New-Object System.Data.SqlClient.SqlConnection
    $connection.ConnectionString = "Data Source=lpc:.\WindgrassBPA;Initial Catalog=$Database;Integrated Security=True;Encrypt=False;Connect Timeout=30"
    try {
        $connection.Open()
        $sql = $connection.CreateCommand()
        $sql.CommandTimeout = 120
        $sql.CommandText = $Command
        $sql.ExecuteNonQuery() | Out-Null
    }
    finally { $connection.Dispose() }
}

function Grant-LogonAsService([string]$Account) {
    $sid = (New-Object Security.Principal.NTAccount($Account)).Translate([Security.Principal.SecurityIdentifier])
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WindgrassBPALsa
{
    [StructLayout(LayoutKind.Sequential)] struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public int Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public string Buffer; }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref LSA_OBJECT_ATTRIBUTES attrs, uint access, out IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, LSA_UNICODE_STRING[] rights, uint count);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint status);
    public static void Grant(byte[] sid, string right)
    {
        var attrs = new LSA_OBJECT_ATTRIBUTES();
        IntPtr handle;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x811, out handle);
        if (status != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(status));
        try
        {
            var name = new LSA_UNICODE_STRING { Buffer = right, Length = (ushort)(right.Length * 2), MaximumLength = (ushort)(right.Length * 2 + 2) };
            status = LsaAddAccountRights(handle, sid, new[] { name }, 1);
            if (status != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(status));
        }
        finally { LsaClose(handle); }
    }
}
'@ -ErrorAction SilentlyContinue
    $bytes = New-Object byte[] $sid.BinaryLength
    $sid.GetBinaryForm($bytes, 0)
    [WindgrassBPALsa]::Grant($bytes, 'SeServiceLogonRight')
}

# The account receives exactly the database permissions the default NETWORK SERVICE worker login has.
function Grant-WorkerDatabaseAccess([string]$Account) {
    Invoke-WorkerSql 'master' @"
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$Account' AND (type <> 'U' OR is_disabled = 1))
    THROW 50005, 'The existing SQL login for the service account is disabled or is not a Windows login.', 1;
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$Account')
    CREATE LOGIN [$Account] FROM WINDOWS;
"@
    Invoke-WorkerSql 'WindgrassBPA' @"
IF USER_ID(N'$Account') IS NULL CREATE USER [$Account] FOR LOGIN [$Account];
DECLARE @sql nvarchar(max) = N'';
SELECT @sql += N'GRANT ' + p.permission_name + N' ON ' + QUOTENAME(s.name) + N'.' + QUOTENAME(o.name) +
    CASE WHEN p.minor_id > 0 THEN N' (' + QUOTENAME(c.name) + N')' ELSE N'' END + N' TO ' + QUOTENAME(N'$Account') + N';'
FROM sys.database_permissions p
JOIN sys.objects o ON o.object_id = p.major_id
JOIN sys.schemas s ON s.schema_id = o.schema_id
LEFT JOIN sys.columns c ON c.object_id = p.major_id AND c.column_id = p.minor_id
WHERE p.grantee_principal_id = USER_ID(N'NT AUTHORITY\NETWORK SERVICE') AND p.class = 1 AND p.state = 'G';
EXEC(@sql);
"@
}

function Set-WorkerServiceAccount([string]$Account, [string]$Password, [string]$WorkerPath) {
    if (-not (Test-WorkerAccountName $Account)) {
        throw "The service account '$Account' must look like DOMAIN\name (a group managed service account ends with `$)."
    }
    $managed = $Account.EndsWith('$')
    if ($managed) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $name = $Account.Split('\')[1].TrimEnd('$')
            Install-ADServiceAccount -Identity $name -ErrorAction Stop
            if (-not (Test-ADServiceAccount -Identity $name)) { throw 'The group managed service account cannot be used on this computer.' }
        }
        catch { Write-Warning "Could not verify the group managed service account on this computer: $($_.Exception.Message)" }
    }
    elseif (-not $Password) {
        throw 'A password is required for a standard domain service account.'
    }

    Write-Host "Granting '$Account' the Log on as a service right and database access..."
    Grant-LogonAsService $Account
    Grant-WorkerDatabaseAccess $Account
    if ($WorkerPath) {
        $acl = & icacls.exe $WorkerPath /grant "${Account}:(OI)(CI)(RX)" /T /C 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Could not grant '$Account' read access to the service files: $($acl -join ' ')" }
    }
    $service = Get-CimInstance Win32_Service -Filter "Name='WindgrassBPADiscovery'"
    if (-not $service) { throw 'The WindgrassBPADiscovery service is not installed.' }
    $change = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{
        StartName = $Account; StartPassword = $(if ($managed) { $null } else { $Password }) }
    if ($change.ReturnValue -ne 0) { throw "Windows rejected the service account (error $($change.ReturnValue)). Check the name and password." }
}
