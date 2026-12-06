namespace WindgrassBPA.Core.Entities;

public sealed class TaskSchedule
{
    public required string Id { get; set; }
    public Guid DomainId { get; set; }
    public Guid? ReportId { get; set; }
    public int IntervalMinutes { get; set; }
    public DateTimeOffset NextRunAtUtc { get; set; }
    public string? LastError { get; set; }
    public byte[] RowVersion { get; set; } = [];
}
