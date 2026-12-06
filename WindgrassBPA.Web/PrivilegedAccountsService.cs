using Microsoft.EntityFrameworkCore;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;

namespace WindgrassBPA.Web;

public sealed record PrivilegedMember(string DistinguishedName, string Kind, string Via);
public sealed record PrivilegedGroup(string Name, string? DistinguishedName, List<PrivilegedMember> Members, string? Warning);
public sealed record PrivilegedAccountsView(DateTimeOffset? CollectedAtUtc, string? CollectionError, List<PrivilegedGroup> Groups);

public sealed class PrivilegedAccountsService(IServiceProvider services, DatabaseConfigurationStatus status, DomainConfiguration domain)
{
    public async Task<PrivilegedAccountsView> GetAsync(CancellationToken token = default)
    {
        if (!status.ConnectionStringConfigured) throw new InvalidOperationException("SQL Server is not configured.");
        var domainName = await domain.GetAsync(token) ?? throw new InvalidOperationException("The joined domain is unavailable.");
        await using var db = await services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>().CreateDbContextAsync(token);
        var current = await db.Domains.AsNoTracking().SingleOrDefaultAsync(d => d.DnsRoot == domainName, token);
        if (current is null) return new(null, "No domain discovery has completed.", []);
        var snapshot = await db.DiscoveryModuleSnapshots.AsNoTracking().SingleOrDefaultAsync(s =>
            s.DomainId == current.Id && s.Module == "Relationships", token);
        if (snapshot?.Generation is not Guid generation || snapshot.LastSuccessAtUtc is null)
            return new(null, "Group memberships have not been collected. Run discovery.", []);

        var records = db.DiscoveryRecords.AsNoTracking().Where(r => r.DomainId == current.Id &&
            r.Module == "Relationships" && r.Generation == generation);
        var spnGeneration = await db.DiscoveryModuleSnapshots.AsNoTracking().Where(s =>
            s.DomainId == current.Id && s.Module == "ServicePrincipalNames" && s.LastSuccessAtUtc != null)
            .Select(s => s.Generation).SingleOrDefaultAsync(token);
        var result = new List<PrivilegedGroup>();
        foreach (var (name, rid) in new[] { ("Domain Admins", 512), ("Schema Admins", 518), ("Enterprise Admins", 519) })
        {
            var sid = current.DomainSid is null ? null : $"{current.DomainSid}-{rid}";
            var root = sid is null ? null : await db.Groups.AsNoTracking().Where(g => g.DomainId == current.Id && g.Sid == sid)
                .Select(g => g.DistinguishedName).FirstOrDefaultAsync(token);
            var verified = root is not null;
            root ??= await db.Groups.AsNoTracking().Where(g => g.DomainId == current.Id && g.SamAccountName == name &&
                    (sid == null || g.Sid == null))
                .Select(g => g.DistinguishedName).FirstOrDefaultAsync(token);
            root ??= await records.Where(r => r.Detail == name && r.Related != null)
                .Select(r => r.Related).FirstOrDefaultAsync(token);
            if (root is null)
            {
                result.Add(new(name, null, [], "Group not found in collected data. It may be outside the OU scope or, for forest-wide groups, in another domain."));
                continue;
            }
            var seenGroups = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { root };
            var seenMembers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var pending = new Queue<string>(); pending.Enqueue(root);
            var members = new List<PrivilegedMember>();
            while (pending.TryDequeue(out var groupDn))
            {
                var hash = DirectoryContainer.Hash(groupDn);
                var direct = await records.Where(r => r.RelatedHash == hash && r.Related == groupDn)
                    .Select(r => r.Name).Distinct().ToListAsync(token);
                var groupNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var userNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var computerNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var serviceAccountKinds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var chunk in direct.Chunk(500))
                {
                    var hashes = chunk.Select(DirectoryContainer.Hash).ToArray();
                    var knownGroups = await db.Groups.AsNoTracking().Where(g => g.DomainId == current.Id && chunk.Contains(g.DistinguishedName))
                        .Select(g => g.DistinguishedName).ToListAsync(token);
                    var nonEmptyGroups = await records.Where(r => r.RelatedHash != null && hashes.Contains(r.RelatedHash))
                        .Select(r => r.Related).Distinct().ToListAsync(token);
                    foreach (var known in knownGroups) groupNames.Add(known);
                    foreach (var known in nonEmptyGroups.Where(x => x is not null && chunk.Contains(x, StringComparer.OrdinalIgnoreCase)))
                        groupNames.Add(known!);
                    var users = await db.Users.AsNoTracking().Where(u => u.DomainId == current.Id && chunk.Contains(u.DistinguishedName))
                        .Select(u => u.DistinguishedName).ToListAsync(token);
                    var computers = await db.Computers.AsNoTracking().Where(c => c.DomainId == current.Id && chunk.Contains(c.DistinguishedName))
                        .Select(c => c.DistinguishedName).ToListAsync(token);
                    foreach (var user in users) userNames.Add(user);
                    foreach (var computer in computers) computerNames.Add(computer);
                    if (spnGeneration is not null)
                    {
                        var serviceAccounts = await db.DiscoveryRecords.AsNoTracking().Where(r =>
                            r.DomainId == current.Id && r.Module == "ServicePrincipalNames" && r.Generation == spnGeneration &&
                            r.Related != null && chunk.Contains(r.Related) &&
                            (r.Type == "msDS-GroupManagedServiceAccount" || r.Type == "msDS-ManagedServiceAccount"))
                            .Select(r => new { r.Related, r.Type }).Distinct().ToListAsync(token);
                        foreach (var account in serviceAccounts)
                            serviceAccountKinds[account.Related!] = account.Type == "msDS-GroupManagedServiceAccount" ? "gMSA" : "Managed service account";
                    }
                }
                foreach (var member in direct)
                {
                    if (string.Equals(member, root, StringComparison.OrdinalIgnoreCase)) continue;
                    var isGroup = groupNames.Contains(member);
                    var kind = isGroup ? "Group" : serviceAccountKinds.GetValueOrDefault(member) ??
                        (userNames.Contains(member) ? "User" : computerNames.Contains(member) ? "Computer" :
                        member.Contains(",CN=Managed Service Accounts,", StringComparison.OrdinalIgnoreCase)
                            ? "Managed service account (inferred)" : "Unresolved");
                    if (seenMembers.Add(member)) members.Add(new(member, kind, groupDn));
                    if (isGroup && seenGroups.Add(member)) pending.Enqueue(member);
                }
            }
            result.Add(new(name, root, members.OrderBy(m => m.Kind).ThenBy(m => m.DistinguishedName, StringComparer.OrdinalIgnoreCase).ToList(),
                verified ? null : "Identified by name only; the built-in group SID could not be verified."));
        }
        return new(snapshot.LastSuccessAtUtc, snapshot.Error, result);
    }
}
