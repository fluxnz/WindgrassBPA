using System.Text.RegularExpressions;

namespace WindgrassBPA.Core.Validation;

public static partial class DnsDomainName
{
    public const string Pattern =
        @"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\.?$";

    public static bool IsValid(string? value) =>
        !string.IsNullOrWhiteSpace(value) && DnsNameRegex().IsMatch(value);

    [GeneratedRegex(Pattern)]
    private static partial Regex DnsNameRegex();
}
