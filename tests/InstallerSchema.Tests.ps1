$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$database = 'WindgrassBPA_Test_' + [guid]::NewGuid().ToString('N')
$connection = New-Object System.Data.SqlClient.SqlConnection
$connection.ConnectionString = "Data Source=lpc:.\$(if ($env:WindgrassBPA_TEST_SQL_INSTANCE) { $env:WindgrassBPA_TEST_SQL_INSTANCE } else { 'WindgrassBPA' });Initial Catalog=master;Integrated Security=True;Encrypt=False;Connect Timeout=10"
$created = $false

function Execute-Sql([string]$sql) {
    $command = $connection.CreateCommand()
    $command.CommandTimeout = 120
    $command.CommandText = $sql
    return $command.ExecuteNonQuery()
}

try {
    $connection.Open()
    [void](Execute-Sql "CREATE DATABASE [$database]")
    $created = $true
    $connection.ChangeDatabase($database)
    $scriptText = Get-Content -LiteralPath (Join-Path $root 'WindgrassBPA.Infrastructure\Data\Migrations\WindgrassBPA.Schema.sql') -Raw
    $batches = @([regex]::Split($scriptText, '(?im)^\s*GO\s*(?:--.*)?$') |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($batches.Count -ne 21) { throw "Expected history and twenty migration batches; got $($batches.Count)." }
    [void](Execute-Sql $batches[0])
    [void](Execute-Sql $batches[1])
    [void](Execute-Sql $batches[2])
    [void](Execute-Sql $batches[3])
    [void](Execute-Sql $batches[4])
    [void](Execute-Sql $batches[5])
    foreach ($batch in $batches) { [void](Execute-Sql $batch) }
    foreach ($batch in $batches) { [void](Execute-Sql $batch) }
    $command = $connection.CreateCommand()
    $command.CommandText = @'
SELECT
    (SELECT COUNT(*) FROM dbo.__EFMigrationsHistory),
    (SELECT COUNT(*) FROM sys.tables WHERE name IN (N'DiscoveryModuleSnapshots', N'ExternalSystems', N'AiAssistantProfiles', N'AiInsightConfigurations', N'AiDiscoveryInsights', N'AiInsightActivities', N'AiFindings', N'EventLogCredentials', N'EventLogReports', N'EventLogRuns', N'TaskSchedules', N'SmtpSettings', N'EmailDeliveries', N'DiscoveryRecords', N'FrameworkSelections', N'WebhookEndpoints', N'FrameworkControls', N'ScanSettings', N'ToolInstallRequests', N'NmapScans', N'AutomatedQuestions'))
'@
    $reader = $command.ExecuteReader()
    try {
        if (-not $reader.Read() -or $reader.GetInt32(0) -ne 20 -or $reader.GetInt32(1) -ne 21) {
            throw 'Schema upgrade did not produce all migrations and tables.'
        }
    } finally { $reader.Dispose() }
    Write-Host 'Passed schema upgrade and repeated idempotent application.'
    $previousDatabase = $env:WindgrassBPA_TEST_DB
    try {
        $env:WindgrassBPA_TEST_DB = $database
        & dotnet run --project (Join-Path $PSScriptRoot 'WindgrassBPA.FeatureTests\WindgrassBPA.FeatureTests.csproj') --no-restore
        if ($LASTEXITCODE -ne 0) { throw 'SQL-backed feature tests failed.' }
    } finally { $env:WindgrassBPA_TEST_DB = $previousDatabase }
}
finally {
    if ($created) {
        $connection.ChangeDatabase('master')
        [void](Execute-Sql "ALTER DATABASE [$database] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$database];")
    }
    $connection.Dispose()
}
