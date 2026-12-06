namespace WindgrassBPA.Core.Entities;

public sealed class ToolInstallRequest
{
    public required string Tool { get; set; }
    public required string Status { get; set; }
    public required string RequestedBy { get; set; }
    public DateTimeOffset RequestedAtUtc { get; set; }
    public DateTimeOffset? CompletedAtUtc { get; set; }
    public string? Result { get; set; }
}
