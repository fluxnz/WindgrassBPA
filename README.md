# Windgrass BPA

Windgrass BPA is a read-only Active Directory best practices analyser. It collects information about your domain and brings it together in one place, so you can spot issues and investigate them. It doesn't make changes to Active Directory or run fixes for you.

## How it works

The website runs in IIS and uses Windows authentication. A separate discovery service collects data from the domain and saves it in SQL Server. You can run scans manually or on a schedule, then browse the results on the dashboard and directory pages.

- **Discovery:** Explore users, computers, groups, privileged accounts, Group Policy, DNS, domain controllers and replication. The locked-users page refreshes regularly. Privileged accounts shows recursive membership and collected types, including managed service accounts found in SPN inventory; a managed-service-account container label is inferred and does not prove the object is a gMSA. Out-of-scope objects can be unresolved.
- **Findings and compliance:** Review potential issues and collected evidence against the built-in starter controls or controls you import. Some checks need manual review or may not have enough evidence to be assessed. Licensed benchmarks such as CIS aren't bundled.
- **Insights and Ask AI:** Optionally connect a local AI model for advisory insights and ask questions from the header about selected data, such as locked users, account status and password policy. Under Settings > Schedules, schedule questions to send answers to a configured outbound webhook; messages over 1,900 characters are truncated. Incoming chatbot messages aren't supported. AI can get things wrong, so check its answers against the underlying results.
- **Event logs and alerts:** Run event-log reports, download report runs as JSON, and send alerts for configured locked accounts or group membership changes through email or supported webhooks. Event-log reports need a separate account with access to the selected controllers.
- **Nmap scans:** Queue a targeted TCP and service scan of a discovered Windows server, including limited SMB and TLS checks and an MS17-010 check. This isn't a complete vulnerability scan and can trigger security alerts.

Discovery only targets the domain the host is joined to. Data can be stale: module pages may show a previous successful collection after an error, and inventory can retain removed objects.

## Getting started

1. Install on a domain-joined Windows workstation or member server using the installer bundle. Run `WindgrassBPA-Setup.exe` as an administrator and follow the prompts.
2. Open the site and sign in with Windows authentication. The installing user is added to the setup administrators group; sign out and back in if the settings aren't available.
3. Use the first-time setup wizard to configure a scan schedule, AI, OU scope, extended checks, frameworks and SMTP. Next saves changes for each step; a newly configured local AI profile without a key is tested and selected for automatic insights. Remote or keyed profiles can be configured later but cannot be used for automatic insights. Everything can also be changed under **Settings**. By default, scans cover the whole domain. OU scope applies only to users, computers and groups; other discovery still covers the domain.
4. Start a scan from **Scan History**. Once it finishes, explore the dashboard and the individual pages. Collection errors are shown alongside the results.
5. If you want AI insights, configure and select a local model under **Settings**. This is optional.

The discovery service can use a domain account or group managed service account for more detailed checks, which can be enabled under **Settings > Scan scope**. Make sure the account has the read access needed for the checks you want to run.

Extended DC Event Logs collects seven days of lockout events and sensitive security-group membership changes, subject to security log access, auditing policy and the displayed collection limits. Sensitive groups include Domain, Schema and Enterprise Admins, built-in administrative/operator groups and groups configured under **Settings > Webhooks > Alerts**. Event 4740 normally identifies a caller computer, not an IP; a matching event 4625 on the same controller, account and workstation within five minutes may provide a possible source IP, but does not establish cause. Read the underlying event logs for investigation.

The locked-users page separately searches the PDC emulator's Security log for events from the last 48 hours, using the discovery service identity. It makes at most five searches per continuously observed locked account, stops when an address is found, and discards the source when the account is no longer locked. If an account unlocks and relocks between refreshes this may not be detected. Each search reads at most 10,000 events of each relevant ID, times out after 30 seconds and reports collection errors or limits; short log retention may leave no evidence. An event 4740 caller computer or a correlated 4625 IP is not definitive proof of the cause.

The open or collapsed state of the main navigation sections is saved in a browser cookie, like the theme preference.

GPO inventory is stored as streamed records, not snapshot JSON; selected detailed settings and collection gaps are reported separately under GPO Analysis when extended checks are enabled. Repadmin exit code 234 signals incomplete data, not a confirmed replication failure; inspect both CSV and text diagnostics.

Compliance checks that read DC settings and services also require WinRM access to each domain controller, appropriate firewall rules and permission for the service account to read those settings. Missing or inaccessible evidence is not treated as a pass. Discovery lists delegation configurations for review, but approval still needs a human decision.

**Settings > Required Tools** shows the discovery service's latest tool check, including optional Npcap status. Npcap is not required for Windgrass TCP connect scans and is not installed by Windgrass. Setup administrators can install supported Windows management tools from this page. Windows may need update access or a restart; the service rechecks availability while idle.

## Before you deploy

The installer is still a preview and hasn't been fully validated on a clean Windows machine. Test it in your environment before using it in production. It sets up the site, database and discovery service, and installs or downloads prerequisites when needed. It supports new installations only; interrupted installs may need manual cleanup.

Uninstalling Windgrass BPA deletes its database. Back up the database before uninstalling.

The installer includes a source-built [Nmap](https://nmap.org/) 7.993. Setup verifies and copies it without downloading Nmap, running its installer or installing Npcap. Windgrass uses only this bundled copy. Nmap may warn that Npcap is missing; Windgrass uses TCP connect scans, which don't need it. Nmap's license and third-party notices are included with the executable, and its source archive is supplied in the bundle. If the bundled copy is missing or fails, compliance port checks use the built-in TCP fallback; targeted Nmap scans report an error.

Remote access requires HTTPS. Protect access to the site, SQL database and backups: directory data, event reports and AI prompts can contain sensitive information. If you use a local AI model on another machine, make sure it's on a trusted network and use HTTPS where possible.

## Building from source

You'll need the .NET 10 SDK. Discovery also needs PowerShell 7 and the Active Directory RSAT module on the domain-joined worker host.

```powershell
dotnet build WindgrassBPA.slnx
```

To build an installer bundle on Windows:

```powershell
.\Build-Installer.ps1
```

Building the installer requires the matching `artifacts\nmap-7.993-custom.zip` and `artifacts\nmap-7.993.tgz` caches; alternatively pass `-NmapArchive` and `-NmapSource`. The Nmap build uses the 7.993 source archive, Nmap Windows auxiliary libraries at SVN revision 39881, Visual C++ 2026 (v145, Win32 Release), and app-local Visual C++ runtime DLLs. Rebuilding Nmap requires updating the expected archive hash in the build and install scripts.

Build outputs, Nmap caches and optional local SQL Server installer media are not included in the source repository.

Use the complete `artifacts\installer` folder or extract the generated `artifacts\installer.zip` for installation.

## Licensing

No project license is currently included. Third-party components have their own terms; review and include the required notices before redistributing. In particular, the vendored Bootstrap files refer to their MIT license, but its full license text is not currently included in this repository.
