namespace WindgrassBPA.Core.Entities;

public sealed class AiDiscoveryInsight
{
    public Guid DomainId { get; set; }
    public required string Section { get; set; }
    public Guid ScanId { get; set; }
    public Guid ProfileRevision { get; set; }
    public Guid ConfigurationRevision { get; set; }
    public DateTimeOffset GeneratedAtUtc { get; set; }
    public string? Text { get; set; }
    public string? Error { get; set; }
}
