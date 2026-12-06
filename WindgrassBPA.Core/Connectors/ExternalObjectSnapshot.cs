namespace WindgrassBPA.Core.Connectors;

public sealed record ExternalObjectSnapshot(
    string Identifier,
    string ObjectType,
    string Name,
    IReadOnlyDictionary<string, string?> Attributes,
    DateTimeOffset ObservedAtUtc);
