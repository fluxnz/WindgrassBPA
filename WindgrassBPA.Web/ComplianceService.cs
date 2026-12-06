using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Discovery.PowerShell;
using WindgrassBPA.Infrastructure.Data;

namespace WindgrassBPA.Web;

public enum ControlStatus { Pass, Fail, Manual, NotAssessed, NotApplicable }

public sealed record ControlResult(FrameworkControl Control, ControlStatus Status, string Observed);

public static class ComplianceCatalog
{
    public const string StarterFramework = "ms-ad-best-practices";

    // Original wording; CIS and other licensed benchmark text is never bundled and must be imported by the user.
    public static readonly IReadOnlyList<FrameworkControl> Starter =
    [
        C("WG-001", "Domain minimum password length is at least 14", "Domain", "domain:MinPasswordLength", "ge", "14", "High"),
        C("WG-002", "Password complexity is enabled", "Domain", "domain:ComplexityEnabled", "eq", "True", "Medium"),
        C("WG-003", "Reversible password encryption is disabled", "Domain", "domain:ReversibleEncryptionEnabled", "eq", "False", "High"),
        C("WG-004", "Account lockout threshold is set (1-10 attempts)", "Domain", "domain:LockoutThreshold", "ge", "1", "Medium"),
        C("WG-005", "Account lockout duration is at least 15 minutes", "Domain", "domain:LockoutDurationMinutes", "ge", "15", "Low"),
        C("WG-006", "Password history remembers at least 24 passwords", "Domain", "domain:PasswordHistoryCount", "ge", "24", "Low"),
        C("WG-007", "AD Recycle Bin is enabled", "Domain", "domain:RecycleBinEnabled", "eq", "True", "Medium"),
        C("WG-008", "Domain Admins has no more than 5 members", "Domain", "domain:DomainAdminsCount", "le", "5", "High"),
        C("WG-009", "Schema Admins is empty outside schema changes", "Domain", "domain:SchemaAdminsCount", "le", "0", "Medium"),
        C("WG-010", "krbtgt password changed within 180 days", "Domain", "domain:KrbtgtPasswordAgeDays", "le", "180", "High"),
        C("WG-020", "LDAP server signing is required on domain controllers", "DC", "reg:SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters!LDAPServerIntegrity", "eq", "2", "High"),
        C("WG-021", "LDAP channel binding is enforced", "DC", "reg:SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters!LdapEnforceChannelBinding", "ge", "1", "Medium"),
        C("WG-022", "SMB signing is required on domain controllers", "DC", "smb:RequireSecuritySignature", "eq", "True", "High"),
        C("WG-023", "SMBv1 is disabled", "DC", "smb:EnableSMB1Protocol", "eq", "False", "High"),
        C("WG-024", "Netlogon requires signing or sealing", "DC", "reg:SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters!RequireSignOrSeal", "eq", "1", "Medium"),
        C("WG-025", "LM hashes are not stored", "DC", "reg:SYSTEM\\CurrentControlSet\\Control\\Lsa!NoLMHash", "eq", "1", "Medium"),
        C("WG-026", "NTLM responses use NTLMv2 only (level 5)", "DC", "reg:SYSTEM\\CurrentControlSet\\Control\\Lsa!LmCompatibilityLevel", "ge", "5", "Medium"),
        C("WG-027", "Anonymous SAM enumeration is restricted", "DC", "reg:SYSTEM\\CurrentControlSet\\Control\\Lsa!RestrictAnonymousSAM", "eq", "1", "Medium"),
        C("WG-028", "LSA protection (RunAsPPL) is enabled", "DC", "reg:SYSTEM\\CurrentControlSet\\Control\\Lsa!RunAsPPL", "ge", "1", "Medium"),
        C("WG-029", "WDigest does not keep clear-text credentials", "DC", "reg:SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest!UseLogonCredential", "ne", "1", "High"),
        C("WG-030", "RDP requires Network Level Authentication", "DC", "reg:SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp!UserAuthentication", "eq", "1", "Medium"),
        C("WG-031", "Print Spooler is not running on domain controllers", "DC", "service:Spooler", "contains", "Stopped", "High"),
        C("WG-032", "Remote Registry is not running", "DC", "service:RemoteRegistry", "contains", "Stopped", "Low"),
        C("WG-033", "Telnet (TCP 23) is closed", "DC", "port:23", "eq", "closed", "High"),
        C("WG-034", "FTP (TCP 21) is closed", "DC", "port:21", "eq", "closed", "High"),
        C("WG-035", "LDAPS (TCP 636) is available", "DC", "port:636", "eq", "open", "Medium"),
        C("WG-036", "Security patch installed within the last 60 days", "DC", "os:DaysSinceLastHotfix", "le", "60", "High"),
        C("WG-037", "Audit: Credential Validation records success and failure", "DC", "audit:Credential Validation", "eq", "Success and Failure", "Medium"),
        C("WG-038", "Audit: Directory Service Changes records success", "DC", "audit:Directory Service Changes", "contains", "Success", "Medium"),
        C("WG-039", "Audit: Security Group Management records success", "DC", "audit:Security Group Management", "contains", "Success", "Medium"),
        C("WG-040", "Audit: Kerberos Authentication Service records success and failure", "DC", "audit:Kerberos Authentication Service", "eq", "Success and Failure", "Low"),
        C("WG-050", "Privileged account tiering and administrative workstation use", "Domain", "", "eq", "", "High"),
        C("WG-051", "Delegation reviewed (unconstrained and constrained delegation)", "Domain", "", "eq", "", "Medium"),
        C("WG-052", "Backups of AD tested with restore", "DC", "", "eq", "", "High")
    ];

    private static FrameworkControl C(string id, string title, string profile, string key, string op, string expected, string severity) =>
        new() { Id = Guid.NewGuid(), FrameworkId = StarterFramework, ControlId = id, Title = title, Profile = profile,
            EvidenceKey = key, Operator = op, Expected = expected, Severity = severity, Source = "Starter" };
}

public static class ComplianceEvaluator
{
    public static readonly string[] Operators = ["eq", "ne", "ge", "le", "contains", "exists", "absent"];
    public static readonly string[] Profiles = ["DC", "Domain", "MemberServer"];

    // Evidence rows are Name=key, Type=target (a DC host name or "Domain"), Detail=observed value.
    public static ControlResult Evaluate(FrameworkControl control, IReadOnlyList<DiscoveryItem> evidence)
    {
        if (string.IsNullOrWhiteSpace(control.EvidenceKey))
        {
            if (control.ControlId == "WG-051" && control.FrameworkId == ComplianceCatalog.StarterFramework)
            {
                var count = evidence.FirstOrDefault(item => item.Name == "delegation:count");
                if (count is null or { Detail: "<error>" })
                    return new(control, ControlStatus.Manual, "Needs manual review. Delegation inventory unavailable; check AD read permissions and rerun discovery.");
                var objects = evidence.Where(item => item.Name == "delegation:object").Select(item => item.Detail);
                return new(control, ControlStatus.Manual,
                    $"Review approval and necessity. Discovered {count.Detail} delegated objects (first 100 shown): {string.Join("; ", objects)}");
            }
            return new(control, ControlStatus.Manual, "Needs manual review.");
        }
        if (control.Profile == "MemberServer")
            return new(control, ControlStatus.NotApplicable, "Member servers were not scanned.");

        var rows = evidence.Where(item => string.Equals(item.Name, control.EvidenceKey, StringComparison.OrdinalIgnoreCase) &&
            (control.Profile == "Domain" ? item.Type == "Domain" : item.Type != "Domain")).ToList();
        var failures = rows.Where(item => item.Detail is not null and not "<error>" && !Matches(control, item.Detail)).ToList();
        var observed = string.Join("; ", rows.Select(item => control.Profile == "Domain" ? item.Detail : $"{ShortName(item.Type)}={item.Detail}"));
        if (failures.Count > 0) return new(control, ControlStatus.Fail, observed);

        var targets = control.Profile == "DC"
            ? evidence.Where(item => item.Name is "collection:target" or "collection:remote")
                .Select(item => item.Type).Distinct(StringComparer.OrdinalIgnoreCase)
            : [];
        var missing = targets.Where(target => !rows.Any(row => string.Equals(row.Type, target, StringComparison.OrdinalIgnoreCase)
            && row.Detail is not null and not "<error>")).ToList();
        if (rows.Count == 0 || rows.Any(item => item.Detail is null or "<error>") || missing.Count > 0)
        {
            var detail = missing.Count > 0 ? $" Missing evidence: {string.Join(", ", missing)}." : "";
            return new(control, ControlStatus.NotAssessed, $"Evidence unavailable or incomplete.{detail} Check DC WinRM, firewall and read permissions.");
        }
        return new(control, ControlStatus.Pass, observed);
    }

    public static bool Matches(FrameworkControl control, string observed)
    {
        var expected = control.Expected.Trim();
        var value = observed.Trim();
        var absent = value == "<absent>";
        switch (control.Operator.ToLowerInvariant())
        {
            case "exists": return !absent;
            case "absent": return absent;
        }
        if (absent) return false;
        switch (control.Operator.ToLowerInvariant())
        {
            case "eq": return Equal(value, expected);
            case "ne": return !Equal(value, expected);
            case "contains": return value.Contains(expected, StringComparison.OrdinalIgnoreCase);
            case "ge" or "le":
                if (!double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var a) ||
                    !double.TryParse(expected, NumberStyles.Float, CultureInfo.InvariantCulture, out var b)) return false;
                return control.Operator.Equals("ge", StringComparison.OrdinalIgnoreCase) ? a >= b : a <= b;
            default: return false;
        }
    }

    private static bool Equal(string a, string b) =>
        double.TryParse(a, NumberStyles.Float, CultureInfo.InvariantCulture, out var x) &&
        double.TryParse(b, NumberStyles.Float, CultureInfo.InvariantCulture, out var y)
            ? x == y : string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static string ShortName(string host) => host.Split('.')[0];
}

public static class ControlCsv
{
    public const string Header = "ControlId,Title,Profile,EvidenceKey,Operator,Expected,Severity";
    private static readonly string[] Severities = ["Low", "Medium", "High", "Critical"];

    public static (List<FrameworkControl> Controls, List<string> Errors) Parse(string frameworkId, string text)
    {
        var controls = new List<FrameworkControl>();
        var errors = new List<string>();
        var rows = ReadRows(text);
        if (rows.Count == 0) return (controls, ["The file is empty."]);
        var columns = rows[0].Select(c => c.Trim().ToLowerInvariant()).ToList();
        int Index(string name) => columns.IndexOf(name);
        if (Index("controlid") < 0 || Index("title") < 0)
            return (controls, [$"The first row must be a header containing at least ControlId and Title ({Header})."]);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 1; i < rows.Count; i++)
        {
            string Cell(string name) { var at = Index(name); return at >= 0 && at < rows[i].Count ? rows[i][at].Trim() : ""; }
            if (rows[i].All(string.IsNullOrWhiteSpace)) continue;
            var id = Cell("controlid"); var title = Cell("title");
            if (id.Length == 0 || id.Length > 64 || title.Length == 0) { errors.Add($"Row {i + 1}: ControlId (max 64) and Title are required."); continue; }
            if (!seen.Add(id)) { errors.Add($"Row {i + 1}: duplicate ControlId {id}."); continue; }
            var profile = Cell("profile"); if (profile.Length == 0) profile = "DC";
            profile = Array.Find(ComplianceEvaluator.Profiles, p => p.Equals(profile, StringComparison.OrdinalIgnoreCase)) ?? "";
            var op = Cell("operator"); if (op.Length == 0) op = "eq";
            op = Array.Find(ComplianceEvaluator.Operators, p => p.Equals(op, StringComparison.OrdinalIgnoreCase)) ?? "";
            var severity = Cell("severity"); if (severity.Length == 0) severity = "Medium";
            severity = Array.Find(Severities, p => p.Equals(severity, StringComparison.OrdinalIgnoreCase)) ?? "";
            if (profile.Length == 0) { errors.Add($"Row {i + 1}: Profile must be DC, Domain or MemberServer."); continue; }
            if (op.Length == 0) { errors.Add($"Row {i + 1}: Operator must be one of {string.Join(", ", ComplianceEvaluator.Operators)}."); continue; }
            if (severity.Length == 0) { errors.Add($"Row {i + 1}: Severity must be Low, Medium, High or Critical."); continue; }
            var key = Cell("evidencekey"); var expected = Cell("expected");
            if (title.Length > 300 || key.Length > 300 || expected.Length > 500) { errors.Add($"Row {i + 1}: a value is too long."); continue; }
            controls.Add(new FrameworkControl { FrameworkId = frameworkId, ControlId = id, Title = title, Profile = profile,
                EvidenceKey = key, Operator = op, Expected = expected, Severity = severity, Source = "Imported" });
        }
        return (controls, errors);
    }

    private static List<List<string>> ReadRows(string text)
    {
        var rows = new List<List<string>>(); var row = new List<string>(); var cell = new StringBuilder(); var quoted = false;
        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (quoted)
            {
                if (ch == '"' && i + 1 < text.Length && text[i + 1] == '"') { cell.Append('"'); i++; }
                else if (ch == '"') quoted = false;
                else cell.Append(ch);
            }
            else if (ch == '"') quoted = true;
            else if (ch == ',') { row.Add(cell.ToString()); cell.Clear(); }
            else if (ch is '\r' or '\n')
            {
                if (ch == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
                row.Add(cell.ToString()); cell.Clear(); rows.Add(row); row = [];
            }
            else cell.Append(ch);
        }
        if (cell.Length > 0 || row.Count > 0) { row.Add(cell.ToString()); rows.Add(row); }
        if (rows.Count > 0 && rows[0].Count > 0) rows[0][0] = rows[0][0].TrimStart('\uFEFF');
        return rows;
    }
}

public sealed record FrameworkResults(string FrameworkId, IReadOnlyList<ControlResult> Results, DateTimeOffset? CollectedAtUtc);

public sealed class ComplianceService(IDbContextFactory<WindgrassBPADbContext> databaseFactory, DomainConfiguration domainConfiguration)
{
    public const int MaximumImportBytes = 1_000_000;

    public async Task<List<FrameworkResults>> EvaluateAsync(CancellationToken token = default)
    {
        await using var database = await databaseFactory.CreateDbContextAsync(token);
        var selected = await database.FrameworkSelections.AsNoTracking().Where(i => i.Enabled).Select(i => i.Id).ToListAsync(token);
        var imported = await database.FrameworkControls.AsNoTracking().Where(c => selected.Contains(c.FrameworkId)).ToListAsync(token);
        var snapshot = await LoadEvidenceAsync(database, token);
        var output = new List<FrameworkResults>();
        foreach (var id in selected.OrderBy(i => i, StringComparer.Ordinal))
        {
            var controls = imported.Where(c => c.FrameworkId == id).ToList();
            if (id == ComplianceCatalog.StarterFramework) controls.AddRange(ComplianceCatalog.Starter);
            if (controls.Count == 0) continue;
            output.Add(new(id, controls.OrderBy(c => c.ControlId, StringComparer.OrdinalIgnoreCase)
                .Select(c => ComplianceEvaluator.Evaluate(c, snapshot.Items)).ToList(), snapshot.CollectedAtUtc));
        }
        return output;
    }

    public async Task<int> CountImportedAsync(string frameworkId, CancellationToken token = default)
    {
        await using var database = await databaseFactory.CreateDbContextAsync(token);
        return await database.FrameworkControls.CountAsync(c => c.FrameworkId == frameworkId, token);
    }

    // Replaces every previously imported control of the framework in one transaction.
    public async Task<int> ImportAsync(string frameworkId, IReadOnlyList<FrameworkControl> controls, CancellationToken token = default)
    {
        if (controls.Count == 0) throw new InvalidOperationException("The file contains no controls.");
        await using var database = await databaseFactory.CreateDbContextAsync(token);
        await using var transaction = await database.Database.BeginTransactionAsync(token);
        await database.FrameworkControls.Where(c => c.FrameworkId == frameworkId).ExecuteDeleteAsync(token);
        database.FrameworkControls.AddRange(controls);
        await database.SaveChangesAsync(token);
        await transaction.CommitAsync(token);
        return controls.Count;
    }

    public async Task ClearImportedAsync(string frameworkId, CancellationToken token = default)
    {
        await using var database = await databaseFactory.CreateDbContextAsync(token);
        await database.FrameworkControls.Where(c => c.FrameworkId == frameworkId).ExecuteDeleteAsync(token);
    }

    public async Task<IReadOnlyList<DiscoveryItem>> GetEvidenceAsync(CancellationToken token = default)
    {
        await using var database = await databaseFactory.CreateDbContextAsync(token);
        return (await LoadEvidenceAsync(database, token)).Items;
    }

    private async Task<(List<DiscoveryItem> Items, DateTimeOffset? CollectedAtUtc)> LoadEvidenceAsync(WindgrassBPADbContext database, CancellationToken token)
    {
        var domain = (await domainConfiguration.GetAsync())?.Trim().TrimEnd('.').ToLowerInvariant();
        if (domain is null) return ([], null);
        var module = PowerShellDiscoveryCommand.Compliance.ToString();
        var snapshot = await database.DiscoveryModuleSnapshots.AsNoTracking()
            .Join(database.Domains.AsNoTracking(), s => s.DomainId, d => d.Id, (s, d) => new { s, d.DnsRoot })
            .Where(x => x.DnsRoot == domain && x.s.Module == module).Select(x => x.s).SingleOrDefaultAsync(token);
        if (snapshot?.DataJson is null) return ([], null);
        var items = JsonSerializer.Deserialize<List<DiscoveryItem>>(snapshot.DataJson, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? [];
        return (items, snapshot.LastSuccessAtUtc);
    }

    // Compact summary for the AI Insight: counts and the failing controls only.
    public static string Summarise(IReadOnlyList<FrameworkResults> frameworks) => JsonSerializer.Serialize(frameworks.Select(f => new
    {
        framework = f.FrameworkId,
        pass = f.Results.Count(r => r.Status == ControlStatus.Pass),
        fail = f.Results.Count(r => r.Status == ControlStatus.Fail),
        manual = f.Results.Count(r => r.Status == ControlStatus.Manual),
        notAssessed = f.Results.Count(r => r.Status == ControlStatus.NotAssessed),
        notApplicable = f.Results.Count(r => r.Status == ControlStatus.NotApplicable),
        failingControls = f.Results.Where(r => r.Status == ControlStatus.Fail).Take(60)
            .Select(r => new { id = r.Control.ControlId, title = r.Control.Title, severity = r.Control.Severity, expected = $"{r.Control.Operator} {r.Control.Expected}", observed = r.Observed })
    }));
}
