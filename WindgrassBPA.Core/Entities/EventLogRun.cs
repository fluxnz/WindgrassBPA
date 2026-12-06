namespace WindgrassBPA.Core.Entities;

public sealed class EventLogRun
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DomainId { get; set; }
    public Guid ReportId { get; set; }
    public required string ReportName { get; set; }
    public required string ControllersJson { get; set; }
    public required string LogName { get; set; }
    public required string EventIds { get; set; }
    public required string Timeframe { get; set; }
    public bool EmailOnCompletion { get; set; }
    public string Status { get; set; } = "Queued";
    public DateTimeOffset QueuedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? StartedAtUtc { get; set; }
    public DateTimeOffset? CompletedAtUtc { get; set; }
    public DateTimeOffset? FromUtc { get; set; }
    public string? ResultsJson { get; set; }
    public string? Error { get; set; }
    public string? AiInsight { get; set; }
    public string? AiError { get; set; }
}
