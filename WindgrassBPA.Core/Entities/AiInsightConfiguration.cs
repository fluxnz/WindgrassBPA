namespace WindgrassBPA.Core.Entities;

public sealed class AiInsightConfiguration
{
    public int Id { get; set; }
    public Guid? ProfileId { get; set; }
    public Guid Revision { get; set; } = Guid.NewGuid();
}
