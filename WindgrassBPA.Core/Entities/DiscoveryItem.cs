namespace WindgrassBPA.Core.Entities;

public sealed record DiscoveryItem(string Name, string Type, string? Detail, string? Related,
    string? LockoutSource = null, string? LockoutSourceStatus = null, int LockoutSourceAttempts = 0);
