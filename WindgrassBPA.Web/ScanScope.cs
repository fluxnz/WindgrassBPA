using System.Text.Json;

namespace WindgrassBPA.Web;

public static class ScanScope
{
    private static readonly string[] DefaultIdentities =
    [
        @"NT AUTHORITY\NETWORK SERVICE", @"NT AUTHORITY\SYSTEM", @"NT AUTHORITY\LOCAL SERVICE"
    ];

    // The built-in service identities have no domain rights, so extended checks need a configured domain account.
    public static bool IsDomainAccount(string? identity) =>
        !string.IsNullOrWhiteSpace(identity) && !DefaultIdentities.Contains(identity, StringComparer.OrdinalIgnoreCase) &&
        !identity.StartsWith("IIS APPPOOL", StringComparison.OrdinalIgnoreCase);

    private sealed record Stored(bool Recursive, List<string>? Bases);

    // Recursive scopes are stored as a plain JSON array; non-recursive ones as {"recursive":false,"bases":[...]}.
    public static IReadOnlyList<string> Parse(string? json) => Read(json).Bases;

    public static bool IsRecursive(string? json) => Read(json).Recursive;

    private static (bool Recursive, List<string> Bases) Read(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return (true, []);
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind == JsonValueKind.Array)
                return (true, Clean(document.RootElement.Deserialize<List<string>>()));
            var stored = document.RootElement.Deserialize<Stored>(new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            return (stored?.Recursive ?? true, Clean(stored?.Bases));
        }
        catch (JsonException) { return (true, []); }
    }

    private static List<string> Clean(List<string>? values) => values?.Where(i => !string.IsNullOrWhiteSpace(i)).ToList() ?? [];

    public static string? Serialize(IEnumerable<string> bases, bool recursive = true)
    {
        var all = bases.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (all.Count == 0) return null;
        if (!recursive) return JsonSerializer.Serialize(new { recursive = false, bases = all });
        // A selected parent already covers its children, so only the top-most selections are stored.
        var top = all.Where(b => !all.Any(o => !o.Equals(b, StringComparison.OrdinalIgnoreCase) &&
            b.EndsWith("," + o, StringComparison.OrdinalIgnoreCase))).ToList();
        return JsonSerializer.Serialize(top);
    }
}
