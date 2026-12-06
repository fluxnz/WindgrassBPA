namespace WindgrassBPA.Core.Entities;

public sealed class DiscoveryModuleSnapshot
{
    public Guid DomainId { get; set; }
    public required string Module { get; set; }
    public string? DataJson { get; set; }
    public DateTimeOffset LastAttemptAtUtc { get; set; }
    public DateTimeOffset? LastSuccessAtUtc { get; set; }
    public string? Error { get; set; }
    public Guid? Generation { get; set; }
}
