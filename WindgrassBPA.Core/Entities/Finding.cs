namespace WindgrassBPA.Core.Entities;

public sealed class Finding
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid DomainId { get; set; }

    public Guid? ObjectGuid { get; set; }

    public string? ObjectType { get; set; }

    public required string Category { get; set; }

    public required string Title { get; set; }

    public required string Description { get; set; }

    public FindingSeverity Severity { get; set; }

    public FindingStatus Status { get; set; } = FindingStatus.New;

    public required string SourceModule { get; set; }

    public DateTimeOffset DetectedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    public ICollection<FindingEvidence> Evidence { get; set; } = new List<FindingEvidence>();
}
