namespace WindgrassBPA.Core.Entities;

public sealed class AiAssistantProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Name { get; set; }
    public required string Location { get; set; }
    public required string Provider { get; set; }
    public required string BaseAddress { get; set; }
    public required string Model { get; set; }
    public string? ProtectedApiKey { get; set; }
    public Guid Revision { get; set; } = Guid.NewGuid();
}
