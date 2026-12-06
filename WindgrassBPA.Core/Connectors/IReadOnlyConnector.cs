namespace WindgrassBPA.Core.Connectors;

public interface IReadOnlyConnector
{
    string Name { get; }

    Task<ConnectorConnectionResult> TestConnectionAsync(CancellationToken cancellationToken);

    IAsyncEnumerable<ExternalObjectSnapshot> DiscoverObjectsAsync(CancellationToken cancellationToken);

    Task<ExternalObjectSnapshot?> GetObjectDetailsAsync(
        string identifier,
        CancellationToken cancellationToken);
}
