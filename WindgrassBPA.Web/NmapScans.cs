using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;

namespace WindgrassBPA.Web;

public sealed class NmapScanService(IServiceProvider services, DatabaseConfigurationStatus status, DomainConfiguration domain)
{
    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<List<ComputerAccount>> ServersAsync(CancellationToken token = default)
    {
        var name = await domain.GetAsync(token) ?? throw new InvalidOperationException("The joined domain is unavailable.");
        await using var db = await Factory.CreateDbContextAsync(token);
        return await db.Computers.AsNoTracking().Where(c => c.Enabled && c.DnsHostName != null &&
            c.OperatingSystem != null && c.OperatingSystem.Contains("Windows Server") &&
            db.Domains.Any(d => d.Id == c.DomainId && d.DnsRoot == name))
            .OrderBy(c => c.DnsHostName).ToListAsync(token);
    }

    public async Task<List<NmapScan>> RecentAsync(CancellationToken token = default)
    {
        var name = await domain.GetAsync(token) ?? throw new InvalidOperationException("The joined domain is unavailable.");
        await using var db = await Factory.CreateDbContextAsync(token);
        return await db.NmapScans.AsNoTracking().Where(s => db.Domains.Any(d => d.Id == s.DomainId && d.DnsRoot == name))
            .OrderByDescending(s => s.QueuedAtUtc).Take(50).ToListAsync(token);
    }

    public async Task QueueAsync(Guid computerId, CancellationToken token = default)
    {
        var server = (await ServersAsync(token)).SingleOrDefault(c => c.ObjectGuid == computerId)
            ?? throw new ArgumentException("Select an enabled, discovered Windows Server in the joined domain.");
        var host = server.DnsHostName!.Trim().TrimEnd('.');
        if (!IsValidHost(host))
            throw new ArgumentException("The discovered server has an invalid DNS host name.");
        await using var db = await Factory.CreateDbContextAsync(token);
        if (await db.NmapScans.AnyAsync(s => s.ComputerId == computerId && (s.Status == "Queued" || s.Status == "Running"), token))
            throw new InvalidOperationException("A scan for this server is already queued or running.");
        db.NmapScans.Add(new NmapScan { DomainId = server.DomainId, ComputerId = computerId, HostName = host });
        await db.SaveChangesAsync(token);
    }

    internal static bool IsValidHost(string host) =>
        !host.StartsWith('-') && host.Length <= 253 && Uri.CheckHostName(host) == UriHostNameType.Dns;
}

public interface INmapScanRunner
{
    Task<string> RunAsync(string host, CancellationToken token);
}

public sealed class NmapScanBackgroundService(IServiceScopeFactory scopes, INmapScanRunner runner, ILogger<NmapScanBackgroundService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var recovered = false;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (!recovered)
                {
                    using var scope = scopes.CreateScope();
                    var db = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
                    await db.NmapScans.Where(s => s.Status == "Running").ExecuteUpdateAsync(s => s
                        .SetProperty(x => x.Status, "Failed").SetProperty(x => x.Error, "The discovery service stopped during the scan.")
                        .SetProperty(x => x.CompletedAtUtc, DateTimeOffset.UtcNow), stoppingToken);
                    recovered = true;
                }
                if (!await ProcessNextAsync(stoppingToken)) await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex) { logger.LogError(ex, "Nmap scan processor failed."); await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken); }
        }
    }

    private async Task<bool> ProcessNextAsync(CancellationToken token)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
        var queued = await db.NmapScans.AsNoTracking().Where(s => s.Status == "Queued")
            .OrderBy(s => s.QueuedAtUtc).FirstOrDefaultAsync(token);
        if (queued is null) return false;
        if (await db.NmapScans.Where(s => s.Id == queued.Id && s.Status == "Queued")
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, "Running").SetProperty(x => x.StartedAtUtc, DateTimeOffset.UtcNow), token) != 1)
            return true;
        try
        {
            var eligible = await scope.ServiceProvider.GetRequiredService<NmapScanService>().ServersAsync(token);
            if (!NmapScanService.IsValidHost(queued.HostName) || !eligible.Any(c => c.ObjectGuid == queued.ComputerId &&
                string.Equals(c.DnsHostName?.Trim().TrimEnd('.'), queued.HostName, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("The target is no longer an eligible discovered server in the joined domain.");
            var result = await runner.RunAsync(queued.HostName, token);
            await db.NmapScans.Where(s => s.Id == queued.Id).ExecuteUpdateAsync(s => s
                .SetProperty(x => x.Status, "Completed").SetProperty(x => x.Result, result)
                .SetProperty(x => x.CompletedAtUtc, DateTimeOffset.UtcNow), token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Nmap scan {ScanId} failed.", queued.Id);
            var error = ex.Message.Length > 2000 ? ex.Message[..2000] : ex.Message;
            await db.NmapScans.Where(s => s.Id == queued.Id).ExecuteUpdateAsync(s => s
                .SetProperty(x => x.Status, "Failed").SetProperty(x => x.Error, error)
                .SetProperty(x => x.CompletedAtUtc, DateTimeOffset.UtcNow), token);
        }
        return true;
    }

}

public sealed class NmapScanRunner : INmapScanRunner
{
    public async Task<string> RunAsync(string host, CancellationToken token)
    {
        var executable = Path.Combine(AppContext.BaseDirectory, "tools", "nmap", "nmap.exe");
        if (!File.Exists(executable))
            throw new InvalidOperationException("The bundled Nmap executable is missing from the discovery service installation.");
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var arg in new[] { "-Pn", "-n", "-sT", "-sV", "--version-light", "--host-timeout", "4m",
            "--script", "smb2-security-mode,smb2-time,ssl-cert,smb-vuln-ms17-010", "-p",
            "21,22,23,25,53,80,88,135,139,389,443,445,464,593,636,1433,3268,3269,3389,5985,5986,8080,8443", host })
            start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Nmap could not be started.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var errors = process.StandardError.ReadToEndAsync(timeout.Token);
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            if (token.IsCancellationRequested) throw;
            throw new TimeoutException("Nmap exceeded the five-minute time limit.");
        }
        var text = await output;
        var error = await errors;
        if (process.ExitCode != 0) throw new InvalidOperationException($"Nmap exited with code {process.ExitCode}: {error}");
        if (text.Contains("due to host timeout", StringComparison.OrdinalIgnoreCase) ||
            error.Contains("due to host timeout", StringComparison.OrdinalIgnoreCase))
            throw new TimeoutException("Nmap timed out before completing the host scan.");
        if (string.IsNullOrWhiteSpace(text)) throw new InvalidOperationException("Nmap returned no scan output.");
        var result = string.IsNullOrWhiteSpace(error) ? text : text + "\nNmap diagnostics:\n" + error;
        return result.Length > 500000 ? result[..500000] + "\n[Output truncated.]" : result;
    }
}
