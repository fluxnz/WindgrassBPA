namespace WindgrassBPA.Core.Entities;

public sealed class AutomatedQuestion
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DomainId { get; set; }
    public required string Question { get; set; }
    public Guid WebhookId { get; set; }
    public int IntervalMinutes { get; set; }
    public bool Enabled { get; set; }
    public bool Running { get; set; }
    public DateTimeOffset NextRunAtUtc { get; set; }
    public DateTimeOffset? LastRunAtUtc { get; set; }
    public string? LastError { get; set; }
}
