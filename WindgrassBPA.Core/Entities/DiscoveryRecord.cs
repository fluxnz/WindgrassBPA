namespace WindgrassBPA.Core.Entities;

public sealed class DiscoveryRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DomainId { get; set; }
    public required string Module { get; set; }
    public Guid Generation { get; set; }
    public required string Name { get; set; }
    public required string Type { get; set; }
    public string? Detail { get; set; }
    public string? Related { get; set; }
    public string? NameHash { get; set; }
    public string? RelatedHash { get; set; }
}
