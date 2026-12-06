namespace WindgrassBPA.Core.Entities;

public sealed class SecurityGroup
{
    public Guid ObjectGuid { get; set; }

    public Guid DomainId { get; set; }

    public string? Sid { get; set; }

    public required string DistinguishedName { get; set; }
    public string? ParentContainerDn { get; set; }
    public string? ParentContainerHash { get; set; }

    public required string SamAccountName { get; set; }

    public string? Description { get; set; }

    public ICollection<GroupMembership> Memberships { get; set; } = new List<GroupMembership>();

    public DateTimeOffset LastSeenAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
