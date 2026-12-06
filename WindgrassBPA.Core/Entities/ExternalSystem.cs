namespace WindgrassBPA.Core.Entities;

public sealed class ExternalSystem
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Name { get; set; }
    public required string Address { get; set; }
    public string? Description { get; set; }
}
