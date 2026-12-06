namespace WindgrassBPA.Core.Entities;

public sealed class GroupMembership
{
    public Guid GroupObjectGuid { get; set; }

    public required SecurityGroup Group { get; set; }

    public Guid MemberObjectGuid { get; set; }

    public required string MemberObjectType { get; set; }
}
