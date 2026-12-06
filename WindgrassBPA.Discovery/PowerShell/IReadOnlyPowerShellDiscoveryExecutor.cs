namespace WindgrassBPA.Discovery.PowerShell;

public interface IReadOnlyPowerShellDiscoveryExecutor
{
    Task<string> ExecuteAsync(
        PowerShellDiscoveryCommand command,
        string domainName,
        CancellationToken cancellationToken);

    IAsyncEnumerable<string> ExecuteItemsAsync(
        PowerShellDiscoveryCommand command,
        string domainName,
        CancellationToken cancellationToken);
}
