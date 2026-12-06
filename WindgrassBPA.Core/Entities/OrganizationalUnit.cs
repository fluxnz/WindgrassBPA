namespace WindgrassBPA.Core.Entities;

public sealed class OrganizationalUnit
{
    public Guid ObjectGuid { get; set; }

    public Guid DomainId { get; set; }

    public required string DistinguishedName { get; set; }

    public string? Name { get; set; }

    public DateTimeOffset LastSeenAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
