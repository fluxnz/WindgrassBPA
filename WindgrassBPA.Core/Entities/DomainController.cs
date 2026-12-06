namespace WindgrassBPA.Core.Entities;

public sealed class DomainController
{
    public Guid ObjectGuid { get; set; }

    public Guid DomainId { get; set; }

    public required string HostName { get; set; }

    public required string DistinguishedName { get; set; }

    public bool IsGlobalCatalog { get; set; }

    public DateTimeOffset LastSeenAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
