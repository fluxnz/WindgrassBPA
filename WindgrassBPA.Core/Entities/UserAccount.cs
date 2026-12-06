namespace WindgrassBPA.Core.Entities;

public sealed class UserAccount
{
    public Guid ObjectGuid { get; set; }

    public Guid DomainId { get; set; }

    public string? Sid { get; set; }

    public required string DistinguishedName { get; set; }
    public string? ParentContainerDn { get; set; }
    public string? ParentContainerHash { get; set; }

    public required string SamAccountName { get; set; }

    public string? UserPrincipalName { get; set; }

    public string? DisplayName { get; set; }
    public string? Country { get; set; }
    public string? Office { get; set; }

    public bool Enabled { get; set; }

    public bool PasswordNeverExpires { get; set; }

    public DateTimeOffset? LastLogonAtUtc { get; set; }

    public DateTimeOffset LastSeenAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
