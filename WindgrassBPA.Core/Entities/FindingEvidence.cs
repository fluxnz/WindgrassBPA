namespace WindgrassBPA.Core.Entities;

public sealed class FindingEvidence
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid FindingId { get; set; }

    public required string Source { get; set; }

    public required string Detail { get; set; }

    public DateTimeOffset CollectedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
