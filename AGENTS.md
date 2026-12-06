# Windgrass BPA project instructions

- Windgrass BPA is a read-only Active Directory analyser. Preserve the discovery service's read-only behavior.
- The Blazor web app, worker, discovery, infrastructure and installer target .NET 10. Run focused tests and `dotnet build WindgrassBPA.slnx` for relevant changes.
- The application version is defined in `WindgrassBPA.Web\WindgrassBPA.Web.csproj`. Increment it for application features, but not for bug fixes or installer-only changes.
- Keep the version visible in the application and update the Help page's latest changes and README when releasing feature changes.
- Keep credentials, deployment data, generated builds and third-party installer media out of source control. The installer uses only the verified source-built Nmap archive and does not install Npcap.
