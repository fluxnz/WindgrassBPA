namespace WindgrassBPA.Core.Entities;

public sealed class AiFinding
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DomainId { get; set; }
    public required string Key { get; set; }
    public required string Title { get; set; }
    public required string Description { get; set; }
    public required string Evidence { get; set; }
    public required string Source { get; set; }
    public Guid? ObjectGuid { get; set; }
    public FindingSeverity Severity { get; set; }
    public FindingStatus Status { get; set; } = FindingStatus.Open;
    public DateTimeOffset DetectedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset AssessedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public Guid AssessedScanId { get; set; }
    public string? AssessmentNote { get; set; }
}
