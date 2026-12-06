namespace WindgrassBPA.Core.Entities;

public sealed class NmapScan
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DomainId { get; set; }
    public Guid ComputerId { get; set; }
    public required string HostName { get; set; }
    public string Status { get; set; } = "Queued";
    public DateTimeOffset QueuedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? StartedAtUtc { get; set; }
    public DateTimeOffset? CompletedAtUtc { get; set; }
    public string? Result { get; set; }
    public string? Error { get; set; }
}
