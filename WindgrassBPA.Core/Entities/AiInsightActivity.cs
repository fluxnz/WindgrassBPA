namespace WindgrassBPA.Core.Entities;

public sealed class AiInsightActivity
{
    public int Id { get; set; }
    public Guid RunId { get; set; }
    public Guid DomainId { get; set; }
    public Guid ScanId { get; set; }
    public Guid ProfileRevision { get; set; }
    public Guid ConfigurationRevision { get; set; }
    public required string Section { get; set; }
    public required string Model { get; set; }
    public required string Status { get; set; }
    public DateTimeOffset StartedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
    public string? Prompt { get; set; }
    public string? Response { get; set; }
    public string? Error { get; set; }
}
