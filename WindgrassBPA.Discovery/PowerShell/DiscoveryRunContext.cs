using System.Text.Json;

namespace WindgrassBPA.Discovery.PowerShell;

// Per-scan options flowed to the read-only PowerShell child processes as environment variables.
public static class DiscoveryRunContext
{
    private static readonly AsyncLocal<Options?> Current = new();
    private static readonly AsyncLocal<IReadOnlyList<string>?> LockedAccounts = new();

    public sealed record Options(IReadOnlyList<string> SearchBases, bool Extended, bool Recursive, IReadOnlyList<string> SensitiveGroups);

    public static void Set(IEnumerable<string>? searchBases, bool extended, bool recursive = true, IEnumerable<string>? sensitiveGroups = null) =>
        Current.Value = new Options((searchBases ?? []).Where(i => !string.IsNullOrWhiteSpace(i)).ToArray(), extended, recursive,
            (sensitiveGroups ?? []).Where(i => !string.IsNullOrWhiteSpace(i)).ToArray());

    public static void SetLockedAccounts(IReadOnlyList<string>? accounts) => LockedAccounts.Value = accounts;
    public static IReadOnlyList<string>? GetLockedAccounts() => LockedAccounts.Value;

    public static void Apply(System.Collections.Generic.IDictionary<string, string?> environment)
    {
        var options = Current.Value;
        environment["WindgrassBPA_DISCOVERY_SEARCHBASES"] = options is { SearchBases.Count: > 0 }
            ? JsonSerializer.Serialize(options.SearchBases) : "";
        environment["WindgrassBPA_DISCOVERY_SEARCHSCOPE"] = options is { Recursive: false } ? "OneLevel" : "Subtree";
        environment["WindgrassBPA_EXTENDED"] = options is { Extended: true } ? "1" : "";
        environment["WindgrassBPA_SENSITIVE_GROUPS"] = options is { SensitiveGroups.Count: > 0 }
            ? JsonSerializer.Serialize(options.SensitiveGroups) : "";
    }
}
