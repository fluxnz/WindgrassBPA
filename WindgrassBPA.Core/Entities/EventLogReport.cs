namespace WindgrassBPA.Core.Entities;

public sealed class EventLogReport
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DomainId { get; set; }
    public required string Name { get; set; }
    public required string ControllersJson { get; set; }
    public required string LogName { get; set; }
    public required string EventIds { get; set; }
    public required string Timeframe { get; set; }
    public bool EmailOnCompletion { get; set; }
}
