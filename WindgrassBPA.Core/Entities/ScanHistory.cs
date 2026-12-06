namespace WindgrassBPA.Core.Entities;

public sealed class ScanHistory
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid DomainId { get; set; }

    public required string Module { get; set; }

    public ScanStatus Status { get; set; } = ScanStatus.Queued;

    public DateTimeOffset StartedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? CompletedAtUtc { get; set; }

    public bool? ExtendedChecksUsed { get; set; }

    public string? ErrorSummary { get; set; }
}
