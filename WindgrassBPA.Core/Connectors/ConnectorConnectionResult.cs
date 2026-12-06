namespace WindgrassBPA.Core.Connectors;

public sealed record ConnectorConnectionResult(
    bool IsSuccessful,
    string? Message,
    DateTimeOffset CheckedAtUtc);
