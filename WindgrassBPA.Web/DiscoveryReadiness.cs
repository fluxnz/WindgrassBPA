namespace WindgrassBPA.Web;

public sealed class DiscoveryReadiness(MachineDomainJoinStatus domainJoinStatus)
{
    public bool CanRun => GetUnavailableReason() is null;

    public string? GetUnavailableReason()
    {
        if (domainJoinStatus.State != DomainJoinState.Joined)
        {
            return "Active Directory discovery requires this computer to be joined to a domain.";
        }

        if (!OperatingSystem.IsWindows())
        {
            return "Active Directory discovery is only available on a Windows domain-joined host.";
        }

        var windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var module = Path.Combine(
            windowsDirectory,
            "System32",
            "WindowsPowerShell",
            "v1.0",
            "Modules",
            "ActiveDirectory",
            "ActiveDirectory.psd1");
        if (!File.Exists(module))
        {
            return "The ActiveDirectory PowerShell module (RSAT) is not installed on this host.";
        }

        var configuredPowerShell = Environment.GetEnvironmentVariable("WindgrassBPA_PWSH_PATH");
        if (!string.IsNullOrWhiteSpace(configuredPowerShell))
        {
            return File.Exists(configuredPowerShell)
                ? null
                : "WindgrassBPA_PWSH_PATH does not point to an existing PowerShell executable.";
        }

        var powerShell7 = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "PowerShell",
            "7",
            "pwsh.exe");
        return File.Exists(powerShell7)
            ? null
            : "PowerShell 7 is not installed or WindgrassBPA_PWSH_PATH does not point to pwsh.exe.";
    }
}
