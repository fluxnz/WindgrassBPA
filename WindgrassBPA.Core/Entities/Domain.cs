namespace WindgrassBPA.Core.Entities;

public sealed class Domain
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public required string DnsRoot { get; set; }

    public string? DomainSid { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
