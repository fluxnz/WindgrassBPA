namespace WindgrassBPA.Core.Entities;

public sealed class ScanSettings
{
    public int Id { get; set; } = 1;

    // Extra read-only checks that need a privileged worker account (DC logs, dcdiag, GPO analysis).
    public bool ExtendedChecks { get; set; }

    public bool SetupCompleted { get; set; }

    // JSON array of OU distinguished names; empty means every OU from the domain root.
    public string? ScopeJson { get; set; }

    public string? WorkerIdentity { get; set; }

    public DateTimeOffset? WorkerIdentityAtUtc { get; set; }
}
