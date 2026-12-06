# Windgrass BPA

Windgrass BPA is a read-only Active Directory best practices analyser. It brings information about your domain together in one place, helping you review your environment and investigate findings.

<a href="screenshot.png?raw=1"><img src="screenshot.png" alt="Windgrass BPA dashboard" width="400"></a>

## Ask AI about your domain

Turn your discovered directory data into answers with **Ask AI**. Enter a question in the header and a configured local AI model can help you explore your environment without digging through individual pages.

Try questions such as:

- "Which accounts are locked out?" and "How many locked accounts are there?"
- "What is the domain password policy?" or "What is the account lockout threshold?"
- "How many members are in Domain Admins?"
- "How many users and computers are enabled in the domain?"
- "Is the user account `j.smith` enabled, and when did they last log on?"
- "Which containers have the most computers?"

Use the locked-users page to investigate possible lockout sources alongside the AI's answers. You can also schedule questions under **Settings > Schedules** and send answers to a configured outbound webhook. Answers are advisory and use collected data, so review them alongside the underlying results.

## How it works

The website runs in IIS and uses Windows authentication. A separate discovery service collects data from the domain and saves it in SQL Server. You can run scans manually or on a schedule, then browse the results on the dashboard and directory pages.

- **Discovery:** Explore users, computers, groups, privileged accounts, Group Policy, DNS, domain controllers and replication. The locked-users page refreshes regularly, and privileged-account views include recursive membership and collected account types.
- **Findings and compliance:** Review findings and collected evidence against the built-in starter controls or controls you import, with support for manual review.
- **Insights and Ask AI:** Connect a local AI model for advisory insights and ask natural-language questions about your discovered directory data.
- **Event logs and alerts:** Run event-log reports, download report runs as JSON, and send alerts for configured locked accounts or group membership changes through email or supported webhooks. Event-log reports need a separate account with access to the selected controllers.
- **Nmap scans:** Queue a targeted TCP and service scan of a discovered Windows server, including SMB, TLS and MS17-010 checks.

Discovery collects information from the domain joined to the host. Scan history and collection status help you review your results.

## Getting started

1. Install on a domain-joined Windows workstation or member server using the installer bundle. Run `WindgrassBPA-Setup.exe` as an administrator and follow the prompts.
2. Open the site and sign in with Windows authentication. The installing user is added to the setup administrators group; sign out and back in if the settings aren't available.
3. Use the first-time setup wizard to configure a scan schedule, AI, OU scope, extended checks, frameworks and SMTP. Next saves changes for each step; a newly configured local AI profile without a key is tested and selected for automatic insights. Settings can also be changed later under **Settings**. By default, scans cover the whole domain; OU scope can be configured for users, computers and groups.
4. Start a scan from **Scan History**. Once it finishes, explore the dashboard and the individual pages.
5. If you want AI insights, configure and select a local model under **Settings**. This is optional.

The discovery service can use a domain account or group managed service account for more detailed checks, which can be enabled under **Settings > Scan scope**. Make sure the account has the read access needed for the checks you want to run.

Extended DC Event Logs collects seven days of lockout events and sensitive security-group membership changes, subject to security log access and auditing policy. Sensitive groups include Domain, Schema and Enterprise Admins, built-in administrative/operator groups and groups configured under **Settings > Webhooks > Alerts**. Correlated events can help identify a possible source IP for investigation alongside the underlying event logs.

The locked-users page searches the PDC emulator's Security log for recent events using the discovery service identity, helping you investigate account lockouts.

The open or collapsed state of the main navigation sections is saved in a browser cookie, like the theme preference.

GPO Analysis presents selected detailed settings when extended checks are enabled. Replication diagnostics include CSV and text output for further investigation.

Compliance checks that read DC settings and services require WinRM access to each domain controller, appropriate firewall rules and permission for the service account to read those settings. Discovery also lists delegation configurations for review.

**Settings > Required Tools** shows the discovery service's latest tool check, including optional Npcap status. Windgrass TCP connect scans work without Npcap. Setup administrators can install supported Windows management tools from this page.

## Before you deploy

The preview installer sets up the site, database and discovery service, and installs or downloads prerequisites when needed. Test it in your environment before using it in production. It supports new installations; interrupted installs may need manual cleanup.

Uninstalling Windgrass BPA deletes its database. Back up the database before uninstalling.

The installer includes a source-built [Nmap](https://nmap.org/) 7.993, which setup verifies and copies for use with Windgrass. TCP connect scans work without Npcap. Nmap's license and third-party notices are included with the executable, and its source archive is supplied in the bundle. Compliance port checks also have a built-in TCP fallback.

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
