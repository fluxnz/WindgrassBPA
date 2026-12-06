namespace WindgrassBPA.Core.Entities;

public sealed class EventLogCredential
{
    public int Id { get; set; }
    public required string Account { get; set; }
    public required string ProtectedPassword { get; set; }
}
