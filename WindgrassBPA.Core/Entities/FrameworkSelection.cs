namespace WindgrassBPA.Core.Entities;

public sealed class FrameworkSelection
{
    public required string Id { get; set; }
    public bool Enabled { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
