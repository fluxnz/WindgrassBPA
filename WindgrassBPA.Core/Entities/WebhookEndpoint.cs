namespace WindgrassBPA.Core.Entities;

public sealed class WebhookEndpoint
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Kind { get; set; }
    public required string Name { get; set; }
    public bool Enabled { get; set; }
    public string Url { get; set; } = "";
    public string Target { get; set; } = "";
    public string Sender { get; set; } = "";
    public string? ProtectedSecret { get; set; }
    public bool HasSecret { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
