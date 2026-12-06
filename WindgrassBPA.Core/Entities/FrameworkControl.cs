namespace WindgrassBPA.Core.Entities;

public sealed class FrameworkControl
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string FrameworkId { get; set; }
    public required string ControlId { get; set; }
    public required string Title { get; set; }
    public string Profile { get; set; } = "DC";
    public string EvidenceKey { get; set; } = "";
    public string Operator { get; set; } = "eq";
    public string Expected { get; set; } = "";
    public string Severity { get; set; } = "Medium";
    public string Source { get; set; } = "Imported";
}
