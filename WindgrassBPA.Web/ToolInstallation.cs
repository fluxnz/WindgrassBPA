using System.Diagnostics;
using System.Text;
using Microsoft.EntityFrameworkCore;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;

namespace WindgrassBPA.Web;

public static class InstallableTools
{
    public const string ActiveDirectory = "ActiveDirectory";
    public const string GroupPolicy = "GroupPolicy";

    public static string? ForDisplayName(string name) => name switch
    {
        "Active Directory PowerShell module" or "repadmin.exe" or "dcdiag.exe" => ActiveDirectory,
        "Group Policy PowerShell module (GPMC)" => GroupPolicy,
        _ => null
    };

    public static bool IsSupported(string tool) => tool is ActiveDirectory or GroupPolicy;
}

public sealed class ToolInstallationService(IServiceProvider services, DatabaseConfigurationStatus status)
{
    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<List<ToolInstallRequest>> GetAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        return await db.ToolInstallRequests.AsNoTracking().ToListAsync(token);
    }

    public async Task QueueAsync(string tool, string requestedBy, CancellationToken token = default)
    {
        if (!InstallableTools.IsSupported(tool)) throw new ArgumentException("This tool cannot be installed by the application.");
        if (string.IsNullOrWhiteSpace(requestedBy) || requestedBy.Length > 256)
            throw new ArgumentException("An authenticated account is required.");
        await using var db = await Factory.CreateDbContextAsync(token);
        var existing = await db.ToolInstallRequests.AsNoTracking().SingleOrDefaultAsync(r => r.Tool == tool, token);
        if (existing is { Status: "Queued" or "Running" })
            throw new InvalidOperationException("An installation for this tool is already queued or running.");
        if (existing is null)
        {
            db.ToolInstallRequests.Add(new ToolInstallRequest
            {
                Tool = tool, Status = "Queued", RequestedBy = requestedBy, RequestedAtUtc = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync(token);
            return;
        }
        var now = DateTimeOffset.UtcNow;
        var updated = await db.ToolInstallRequests.Where(r => r.Tool == tool && r.Status != "Queued" && r.Status != "Running")
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.Status, "Queued").SetProperty(r => r.RequestedBy, requestedBy)
                .SetProperty(r => r.RequestedAtUtc, now).SetProperty(r => r.CompletedAtUtc, (DateTimeOffset?)null)
                .SetProperty(r => r.Result, (string?)null), token);
        if (updated != 1) throw new InvalidOperationException("An installation for this tool is already queued or running.");
    }
}

public interface IWindowsToolInstaller
{
    Task<string> InstallAsync(string tool, CancellationToken token);
}

public sealed class WindowsToolInstaller : IWindowsToolInstaller
{
    private const string Script = """
$ErrorActionPreference = 'Stop'
$tool = $args[0]
if ($tool -notin 'ActiveDirectory', 'GroupPolicy') { throw 'Unsupported tool.' }
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
$restart = $false
if ($os.ProductType -eq 1) {
    $name = if ($tool -eq 'GroupPolicy') { 'Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0' } else { 'Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0' }
    $feature = Get-WindowsCapability -Online -Name $name -ErrorAction Stop
    if (-not $feature) { throw "Windows capability $name was not found." }
    if ($feature.State -ne 'Installed') {
        $result = Add-WindowsCapability -Online -Name $name -ErrorAction Stop
        if (-not $result) { throw 'Windows returned no installation result.' }
        $restart = [bool]$result.RestartNeeded
    }
} else {
    Import-Module ServerManager -ErrorAction Stop
    $names = if ($tool -eq 'GroupPolicy') { @('GPMC') } else { @('RSAT-AD-PowerShell', 'RSAT-ADDS-Tools') }
    foreach ($name in $names) {
        $feature = Get-WindowsFeature -Name $name -ErrorAction Stop
        if (-not $feature) { throw "Windows feature $name was not found." }
        if (-not $feature.Installed) {
            $result = Install-WindowsFeature -Name $name -IncludeManagementTools -ErrorAction Stop
            if (-not $result -or -not $result.Success) { throw "Windows could not install $name." }
            if ([string]$result.RestartNeeded -eq 'Yes') { $restart = $true }
        }
    }
}
if ($restart) { 'Installation completed. Windows reports that a restart is required.' }
else { 'Installation completed. The discovery service will recheck tool availability.' }
""";

    public async Task<string> InstallAsync(string tool, CancellationToken token)
    {
        if (!InstallableTools.IsSupported(tool)) throw new ArgumentException("This tool cannot be installed by the application.");
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows tools require Windows.");
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        // The script and tool argument are both fixed allowlisted values, never user-supplied PowerShell.
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes($"& {{ {Script}\n}} '{tool}'"));
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start Windows PowerShell.");
        var output = ReadLimitedAsync(process.StandardOutput);
        var errors = ReadLimitedAsync(process.StandardError);
        await process.WaitForExitAsync(token);
        var message = (await output).Trim();
        var error = (await errors).Trim();
        if (process.ExitCode != 0) throw new InvalidOperationException($"Windows feature installation failed: {error}");
        if (string.IsNullOrWhiteSpace(message)) throw new InvalidOperationException("Windows returned no installation result.");
        return message;
    }

    private static async Task<string> ReadLimitedAsync(StreamReader reader)
    {
        var result = new StringBuilder();
        var buffer = new char[1024];
        int count;
        while ((count = await reader.ReadAsync(buffer)) > 0)
        {
            var remaining = 4000 - result.Length;
            if (remaining > 0) result.Append(buffer, 0, Math.Min(count, remaining));
        }
        return result.ToString();
    }
}

public sealed class ToolInstallBackgroundService(IServiceScopeFactory scopes, IWindowsToolInstaller installer,
    ILogger<ToolInstallBackgroundService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var recovered = false;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
                if (!recovered)
                {
                    await db.ToolInstallRequests.Where(r => r.Status == "Running").ExecuteUpdateAsync(setters => setters
                        .SetProperty(r => r.Status, "Interrupted")
                        .SetProperty(r => r.Result, "The installation service stopped. Windows may still be installing features. Check Windows feature status and pending restarts before retrying.")
                        .SetProperty(r => r.CompletedAtUtc, DateTimeOffset.UtcNow), stoppingToken);
                    recovered = true;
                }
                var request = await db.ToolInstallRequests.AsNoTracking().Where(r => r.Status == "Queued")
                    .OrderBy(r => r.RequestedAtUtc).FirstOrDefaultAsync(stoppingToken);
                if (request is null) { await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken); continue; }
                if (await db.ToolInstallRequests.Where(r => r.Tool == request.Tool && r.Status == "Queued")
                    .ExecuteUpdateAsync(s => s.SetProperty(r => r.Status, "Running"), stoppingToken) != 1) continue;
                string result;
                string finalStatus;
                try
                {
                    result = await installer.InstallAsync(request.Tool, stoppingToken);
                    finalStatus = "Completed";
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { throw; }
                catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or IOException or
                    System.ComponentModel.Win32Exception or PlatformNotSupportedException)
                {
                    logger.LogError(ex, "Windows tool installation failed for {Tool}.", request.Tool);
                    result = ex.Message;
                    finalStatus = "Failed";
                }
                if (result.Length > 2000) result = result[..2000];
                while (true)
                {
                    try
                    {
                        await db.ToolInstallRequests.Where(r => r.Tool == request.Tool && r.Status == "Running")
                            .ExecuteUpdateAsync(s => s.SetProperty(r => r.Status, finalStatus)
                                .SetProperty(r => r.Result, result).SetProperty(r => r.CompletedAtUtc, DateTimeOffset.UtcNow), stoppingToken);
                        break;
                    }
                    catch (Microsoft.Data.SqlClient.SqlException ex) when (!stoppingToken.IsCancellationRequested)
                    {
                        logger.LogError(ex, "Could not save Windows tool installation result for {Tool}; retrying.", request.Tool);
                        await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
                    }
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                logger.LogError(ex, "Tool installation queue failed.");
                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
            }
        }
    }
}
