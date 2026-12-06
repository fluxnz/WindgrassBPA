namespace WindgrassBPA.Core.Entities;

public sealed class EmailDelivery
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Subject { get; set; }
    public required string Body { get; set; }
    public required string Recipients { get; set; }
    public string Status { get; set; } = "Pending";
    public int Attempts { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset NextAttemptAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? SentAtUtc { get; set; }
    public string? Error { get; set; }
    public string? LockAccount { get; set; }
    public DateTimeOffset? LockSinceUtc { get; set; }
    public Guid? WebhookId { get; set; }
}
