using System.Net;
using System.Data.Common;
using System.Text;
using System.Text.Json;
using System.Reflection;
using System.Security.Claims;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Discovery.PowerShell;
using WindgrassBPA.Web;
using WindgrassBPA.Web.Components;
using WindgrassBPA.Web.Components.Pages;
using WindgrassBPA.Web.Components.Layout;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.JSInterop;

var sourceExecutor = new LockSourceTestExecutor();
using (var sourceServices = new ServiceCollection().BuildServiceProvider())
{
    var worker = new LockedUsersBackgroundService(sourceServices.GetRequiredService<IServiceScopeFactory>(),
        sourceExecutor, Microsoft.Extensions.Logging.Abstractions.NullLogger<LockedUsersBackgroundService>.Instance);
    var search = typeof(LockedUsersBackgroundService).GetMethod("FindSourcesAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
    var locked = new List<DiscoveryItem> { new("alice", "Locked user", null, "CN=Alice"), new("bob", "Locked user", null, "CN=Bob") };
    for (var i = 0; i < 6; i++)
        await (Task)search.Invoke(worker, [locked, "example.test", CancellationToken.None])!;
    Assert(sourceExecutor.Calls == 5 && locked[0].LockoutSource == "192.0.2.1" &&
        locked[0].LockoutSourceAttempts == 1 && locked[1].LockoutSourceAttempts == 5 &&
        locked[1].LockoutSourceStatus!.Contains("5 of 5", StringComparison.Ordinal) &&
        sourceExecutor.Requests.Skip(1).All(r => r.SequenceEqual(["bob"])),
        "Lockout searches must stop for found sources and after five attempts per account.");
    worker.Dispose();
}

var bundledNmap = Path.Combine(AppContext.BaseDirectory, "tools", "nmap", "nmap.exe");
Assert(!File.Exists(bundledNmap), "The Nmap missing-bundle test requires a clean test output directory.");
var fakeNmapPath = Path.Combine(Path.GetTempPath(), $"windgrass-nmap-test-{Guid.NewGuid():N}");
var originalPath = Environment.GetEnvironmentVariable("PATH");
try
{
    Directory.CreateDirectory(fakeNmapPath);
    File.WriteAllText(Path.Combine(fakeNmapPath, "nmap.exe"), "not the bundled Nmap");
    Environment.SetEnvironmentVariable("PATH", fakeNmapPath + Path.PathSeparator + originalPath);
    try
    {
        await new NmapScanRunner().RunAsync("127.0.0.1", CancellationToken.None);
        throw new Exception("A PATH Nmap must not be used when the bundled executable is missing.");
    }
    catch (InvalidOperationException ex) when (ex.Message.Contains("bundled Nmap executable is missing"))
    {
    }
}
finally
{
    Environment.SetEnvironmentVariable("PATH", originalPath);
    Directory.Delete(fakeNmapPath, recursive: true);
}

var handler = new FakeHandler();
var client = new HttpClient(handler) { BaseAddress = new Uri("http://127.0.0.1:11434/") };
var ai = new LocalAiService(client);
var answer = await ai.AskAsync("local-model:latest", "What is a domain controller?");
Assert(answer == "A local answer", "The local model response was not returned.");
Assert(handler.RequestUri == new Uri("http://127.0.0.1:11434/api/generate"), "The request was not sent to the local endpoint.");
using (var request = JsonDocument.Parse(handler.Body!))
{
    Assert(request.RootElement.GetProperty("model").GetString() == "local-model:latest", "Model name was not sent.");
    Assert(request.RootElement.GetProperty("prompt").GetString() == "What is a domain controller?", "Question was not sent.");
    Assert(!request.RootElement.TryGetProperty("evidence", out _), "Directory evidence must not be sent automatically.");
}

await ThrowsAsync<ArgumentException>(() => ai.AskAsync("invalid model", "Question"));
await ThrowsAsync<ArgumentException>(() => ai.AskAsync("model", new string('x', 4001)));
handler.Status = HttpStatusCode.BadRequest;
await ThrowsAsync<HttpRequestException>(() => ai.AskAsync("model", "Question"));

var systems = new ExternalSystemService(new ServiceCollection().BuildServiceProvider(), new DatabaseConfigurationStatus(false));
var invalidProfiles = new AiAssistantProfileService(new ServiceCollection().BuildServiceProvider(), new DatabaseConfigurationStatus(false));
var transport = new Microsoft.AspNetCore.Http.DefaultHttpContext();
transport.Connection.LocalIpAddress = IPAddress.Loopback;
transport.Connection.RemoteIpAddress = IPAddress.Loopback.MapToIPv6();
Assert(TransportSecurity.IsAllowed(transport), "Loopback HTTP must be allowed.");
transport.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.1");
Assert(!TransportSecurity.IsAllowed(transport), "Remote HTTP must be rejected.");
transport.Request.Scheme = "https";
Assert(TransportSecurity.IsAllowed(transport), "HTTPS must be allowed.");
Assert(!TransportSecurity.IsAllowed(transport, loopbackOnly: true), "Loopback-only installations must reject remote HTTPS.");
transport.Connection.RemoteIpAddress = IPAddress.Loopback;
Assert(TransportSecurity.IsAllowed(transport, loopbackOnly: true), "Loopback-only installations must allow local HTTPS.");
foreach (var (location, address) in new[]
{
    ("Local", "http://example.test/"), ("Remote", "http://example.test/"),
    ("Local", "http://8.8.8.8:11434/"), ("Local", "https://8.8.8.8:11434/"),
    ("Local", "http://172.15.255.255/"), ("Local", "http://172.32.0.0/"),
    ("Local", "http://169.254.1.1/"), ("Local", "http://[2001:4860:4860::8888]/"),
    ("Local", "http://user:password@192.168.1.2/"), ("Local", "http://192.168.1.2/?token=secret"),
    ("Local", "ftp://192.168.1.2/"),
    ("Remote", "https://user:password@example.test/"), ("Remote", "https://example.test/?token=secret"),
    ("Remote", "https://example.test/#fragment")
})
{
    await ThrowsAsync<ArgumentException>(() => invalidProfiles.SaveAsync(null, "Profile", location, "OpenAI", address, "model", null, false));
}
var localHandler = new ProviderHandler { Response = "{\"message\":{\"role\":\"assistant\",\"content\":\"OK\"},\"done\":true}" };
var localClient = new AiAssistantClient(new HttpClient(localHandler), invalidProfiles);
foreach (var address in new[]
{
    "http://127.0.0.1:11434/", "http://localhost:11434/", "http://10.0.0.1:11434/",
    "http://172.16.0.1:11434/", "http://172.31.255.254:11434/", "http://192.168.3.22:11434/",
    "https://192.168.3.22:11434/", "http://[fd00::1]:11434/", "http://[::1]:11434/",
    "http://[::ffff:192.168.1.10]:11434/", "https://gpu.example.test:11434/"
})
{
    var profile = new AiProfileInfo(Guid.NewGuid(), "Local", "Local", "Ollama", address, "model", false, Guid.NewGuid());
    Assert(await localClient.AskLocalAsync(profile, "test") == "OK" &&
        localHandler.Address == new Uri(new Uri(address), "api/chat"),
        $"Local model requests must reach the configured address: {address}");
}
using (var request = JsonDocument.Parse(localHandler.Body!))
{
    Assert(request.RootElement.GetProperty("model").GetString() == "model" &&
        !request.RootElement.GetProperty("stream").GetBoolean() &&
        request.RootElement.GetProperty("messages")[0].GetProperty("role").GetString() == "system" &&
        request.RootElement.GetProperty("messages")[1].GetProperty("role").GetString() == "user" &&
        request.RootElement.GetProperty("messages")[1].GetProperty("content").GetString() == "test",
        "Ollama chat requests must send the model, non-streaming messages and user content.");
}
localHandler.Response = "{\"message\":{\"role\":\"assistant\",\"content\":\"\"}}";
await ThrowsAsync<InvalidOperationException>(() => localClient.AskLocalAsync(
    new AiProfileInfo(Guid.NewGuid(), "Local", "Local", "Ollama", "http://127.0.0.1:11434/", "model", false, Guid.NewGuid()), "test"));
localHandler.Response = "{\"message\":{\"role\":\"assistant\",\"content\":\"Incomplete\"},\"done\":true,\"done_reason\":\"length\"}";
await ThrowsAsync<InvalidOperationException>(() => localClient.AskLocalAsync(
    new AiProfileInfo(Guid.NewGuid(), "Local", "Local", "Ollama", "http://127.0.0.1:11434/", "model", false, Guid.NewGuid()), "test"));
var localCalls = localHandler.Calls;
await ThrowsAsync<ArgumentException>(() => localClient.AskLocalAsync(
    new AiProfileInfo(Guid.NewGuid(), "Local", "Local", "Ollama", "http://gpu.example.test:11434/", "model", false, Guid.NewGuid()), "test"));
Assert(localHandler.Calls == localCalls, "HTTP hostnames must be rejected before sending model data.");
var formatted = AiMarkdown.Render("## Findings\n\n**Important**\n\n| Item | Status |\n| --- | --- |\n| DNS | Check |\n\n<script>alert(1)</script>\n\n[bad](javascript:alert(1))\n\n![tracker](https://example.test/track)");
Assert(formatted.Contains("<strong>Important</strong>", StringComparison.Ordinal) &&
    formatted.Contains("<table>", StringComparison.Ordinal) &&
    !formatted.Contains("<script", StringComparison.OrdinalIgnoreCase) &&
    !formatted.Contains("<img", StringComparison.OrdinalIgnoreCase) &&
    !formatted.Contains("href=", StringComparison.OrdinalIgnoreCase),
    "AI Markdown must render useful formatting without executable HTML, links or external images.");
var logsAuthorization = typeof(AiLogs).GetCustomAttribute<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>();
Assert(logsAuthorization?.Policy == "ConfigureWindgrassBPA", "AI logs must require setup administrator access.");
var exportRun = new EventLogRun
{
    ReportName = "Lockouts", ControllersJson = "[\"dc.example.test\"]", LogName = "Security",
    EventIds = "4740", Timeframe = "1h", Status = "Partial", Error = "One controller failed",
    ResultsJson = "[{\"EventId\":4740,\"Message\":\"locked\"}]"
};
using (var exported = JsonDocument.Parse(EventLogExport.Serialize(exportRun)))
{
    Assert(exported.RootElement.GetProperty("Controllers")[0].GetString() == "dc.example.test" &&
        exported.RootElement.GetProperty("Events")[0].GetProperty("EventId").GetInt32() == 4740 &&
        exported.RootElement.GetProperty("Error").GetString() == "One controller failed",
        "Report exports must include structured events and collection errors.");
}
exportRun.ResultsJson = null;
using (var exported = JsonDocument.Parse(EventLogExport.Serialize(exportRun)))
    Assert(exported.RootElement.GetProperty("Events").ValueKind == JsonValueKind.Null, "Unavailable events must not be reported as an empty result.");
exportRun.ResultsJson = "invalid";
await ThrowsAsync<JsonException>(() => Task.Run(() => EventLogExport.Serialize(exportRun)));
await ThrowsAsync<ArgumentException>(() => invalidProfiles.SaveAsync(null, "Profile", "Remote", "Copilot", "https://example.test/", "model", null, false));
foreach (var address in new[]
{
    "https://user:password@example.test/", "https://example.test/?token=secret",
    "https://example.test/#secret", "javascript:alert(1)", "not a url"
})
{
    await ThrowsAsync<ArgumentException>(() => systems.AddAsync("System", address, null));
}
await ThrowsAsync<ArgumentException>(() => systems.AddAsync("", "https://example.test/", null));
var probeHandler = new HeadHandler();
var probe = new ExternalSystemProbe(new HttpClient(probeHandler));
Assert(await probe.TestAsync("https://example.test/status") == 401, "The probe should return the actual HTTP status.");
Assert(probeHandler.Calls == 1 && probeHandler.Method == HttpMethod.Head &&
    !probeHandler.HadContent && !probeHandler.HadAuthorization, "The probe must send a single unauthenticated HEAD request.");
await ThrowsAsync<ArgumentException>(() => probe.TestAsync("https://example.test/?token=secret"));
Assert(probeHandler.Calls == 1, "Invalid probe addresses must not send requests.");
Console.WriteLine("Passed local AI, external-link validation, and connectivity probe tests.");
Assert(EventLogReportService.ParseEventIds("4740, 4625,4740").SequenceEqual([4625, 4740]),
    "Event IDs should be validated and deduplicated.");
await ThrowsAsync<ArgumentException>(() => Task.FromResult(EventLogReportService.ParseEventIds("4740,abc")));
await ThrowsAsync<ArgumentException>(() => Task.FromResult(EventLogReportService.ParseEventIds("65536")));
var endOfMarch = new DateTimeOffset(2026, 3, 31, 12, 0, 0, TimeSpan.Zero);
Assert(EventLogReportService.StartTime("1m", endOfMarch) == endOfMarch.AddMonths(-1), "One month must use a calendar month.");
Assert(ScheduleBackgroundService.NextRun(endOfMarch, 60, endOfMarch.AddHours(3)) == endOfMarch.AddHours(4),
    "Missed intervals must advance to the next future occurrence.");
Assert(DirectoryContainer.ParentOf(@"CN=Smith\, Jane,OU=Staff,DC=example,DC=test") == "OU=Staff,DC=example,DC=test",
    "Escaped commas must not terminate the first RDN.");
Assert(DirectoryContainer.ParentOf(@"CN=Slash\\,OU=Staff,DC=example,DC=test") == "OU=Staff,DC=example,DC=test",
    "An even number of backslashes must not escape the separator.");
var smtpListener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
smtpListener.Start();
try
{
    var smtpPort = ((IPEndPoint)smtpListener.LocalEndpoint).Port;
    var server = Task.Run(async () =>
    {
        using var socket = await smtpListener.AcceptTcpClientAsync();
        await using var stream = socket.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        await using var writer = new StreamWriter(stream, Encoding.ASCII, leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
        await writer.WriteLineAsync("220 localhost ESMTP");
        var data = false;
        var content = new StringBuilder();
        while (await reader.ReadLineAsync() is { } line)
        {
            if (data)
            {
                if (line == ".") { data = false; await writer.WriteLineAsync("250 accepted"); }
                else content.AppendLine(line);
            }
            else if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase)) await writer.WriteLineAsync("250 localhost");
            else if (line.StartsWith("MAIL FROM", StringComparison.OrdinalIgnoreCase) || line.StartsWith("RCPT TO", StringComparison.OrdinalIgnoreCase))
                await writer.WriteLineAsync("250 accepted");
            else if (line.Equals("DATA", StringComparison.OrdinalIgnoreCase)) { data = true; await writer.WriteLineAsync("354 send data"); }
            else if (line.Equals("QUIT", StringComparison.OrdinalIgnoreCase)) { await writer.WriteLineAsync("221 bye"); break; }
            else await writer.WriteLineAsync("250 accepted");
        }
        return content.ToString();
    });
    await new SmtpSender().SendAsync(new SmtpSettings { Host = "127.0.0.1", Port = smtpPort, UseTls = false,
        FromAddress = "from@example.test", Recipients = "to@example.test" },
        new EmailDelivery { Subject = "SMTP test", Body = "delivery-body-marker", Recipients = "to@example.test" }, CancellationToken.None);
    var smtpContent = await server.WaitAsync(TimeSpan.FromSeconds(10));
    Assert(smtpContent.Contains(Convert.ToBase64String(Encoding.UTF8.GetBytes("delivery-body-marker")), StringComparison.Ordinal),
        "SMTP transport must deliver the message to a local test server.");
}
finally { smtpListener.Stop(); }

var navigation = new TestNavigationManager();
var uiServices = new ServiceCollection();
uiServices.AddLogging();
uiServices.AddAuthorizationCore(options => options.AddPolicy("ConfigureWindgrassBPA", policy => policy.RequireRole("admin")));
uiServices.AddSingleton<INavigationInterception, TestNavigationInterception>();
uiServices.AddSingleton<IScrollToLocationHash, TestScrollToLocationHash>();
uiServices.AddSingleton<IJSRuntime, TestJsRuntime>();
uiServices.AddSingleton<NavigationManager>(navigation);
uiServices.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
uiServices.AddSingleton(new DatabaseConfigurationStatus(false));
uiServices.AddSingleton<DomainConfiguration>();
uiServices.AddSingleton<MachineDomainJoinStatus>();
uiServices.AddSingleton<DiscoveryReadiness>();
uiServices.AddScoped<DirectoryInventoryService>();
uiServices.AddScoped<AiInsightService>();
uiServices.AddScoped<PrivilegedAccountsService>();
uiServices.AddScoped<AskAiNavigationState>();
await using (var uiProvider = uiServices.BuildServiceProvider())
await using (var renderer = new HtmlRenderer(uiProvider, uiProvider.GetRequiredService<ILoggerFactory>()))
{
    foreach (var (route, title, module) in new[]
    {
        ("sites", "Sites &amp; Subnets", PowerShellDiscoveryCommand.SitesAndSubnets),
        ("domain-controllers", "Domain Controllers", PowerShellDiscoveryCommand.DomainControllers),
        ("relationships", "Nested Groups", PowerShellDiscoveryCommand.Relationships),
        ("replication", "Replication", PowerShellDiscoveryCommand.Replication),
        ("spns", "SPNs", PowerShellDiscoveryCommand.ServicePrincipalNames)
    })
    {
        navigation.NavigateTo(route);
        var parameters = ParameterView.FromDictionary(new Dictionary<string, object?> { ["Module"] = module });
        var html = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<DiscoveryModules>(parameters)).ToHtmlString());
        Assert(html.Contains(title, StringComparison.Ordinal), $"The {route} page did not render its title.");
        Assert(html.Contains("Configure SQL Server", StringComparison.Ordinal), $"The {route} page did not report unavailable SQL.");
    }
    navigation.NavigateTo("group-policy");
    var routerParameters = ParameterView.FromDictionary(new Dictionary<string, object?>
    {
        ["Value"] = Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity("test")))),
        ["ChildContent"] = (RenderFragment)(builder =>
        {
            builder.OpenComponent<Routes>(0);
            builder.CloseComponent();
        })
    });
    var router = await renderer.Dispatcher.InvokeAsync(() =>
        renderer.RenderComponentAsync<CascadingValue<Task<AuthenticationState>>>(routerParameters));
    foreach (var (route, heading) in new[]
    {
        ("dns", "DNS"), ("sites", "Sites &amp; Subnets"),
        ("domain-controllers", "Domain Controllers"), ("relationships", "Nested Groups"),
        ("replication", "Replication"), ("spns", "SPNs"),
        ("group-policy", "Group Policy"), ("privileged-accounts", "Privileged Accounts")
    })
    {
        await renderer.Dispatcher.InvokeAsync(() => navigation.NavigateTo(route));
        var html = await renderer.Dispatcher.InvokeAsync(router.ToHtmlString);
        Assert(html.Contains($"<h1>{heading}</h1>", StringComparison.Ordinal),
            $"Navigating directly to {route} did not update the page heading.");
    }
    await renderer.Dispatcher.InvokeAsync(() => navigation.NavigateTo("ai-logs"));
    var deniedLogs = await renderer.Dispatcher.InvokeAsync(router.ToHtmlString);
    Assert(deniedLogs.Contains("Access denied", StringComparison.Ordinal) &&
        !deniedLogs.Contains("Current activity", StringComparison.Ordinal),
        "AI logs must not render for users outside the setup administrator policy.");
    var help = await renderer.Dispatcher.InvokeAsync(async () =>
        (await renderer.RenderComponentAsync<Help>()).ToHtmlString());
    var menu = await renderer.Dispatcher.InvokeAsync(async () =>
        (await renderer.RenderComponentAsync<NavMenu>()).ToHtmlString());
    Assert(menu.IndexOf("DISCOVERY", StringComparison.Ordinal) < menu.IndexOf("Privileged Accounts", StringComparison.Ordinal) &&
        menu.IndexOf("Privileged Accounts", StringComparison.Ordinal) < menu.IndexOf("INTELLIGENCE", StringComparison.Ordinal) &&
        !menu.Contains("href=\"/ask-ai\"", StringComparison.Ordinal),
        "Privileged accounts must appear in Discovery and Ask AI must not appear in the menu.");
    var scopeJson = ScanScope.Serialize(["OU=A,DC=x", "OU=B,OU=A,DC=x", "OU=C,DC=x"]);
    Assert(ScanScope.Parse(scopeJson).SequenceEqual(["OU=A,DC=x", "OU=C,DC=x"]) && ScanScope.Serialize([]) is null &&
        !ScanScope.IsDomainAccount(@"NT AUTHORITY\NETWORK SERVICE") && ScanScope.IsDomainAccount(@"CORP\svc-bpa$"),
        "OU scope must keep only top-most OUs and built-in identities must not enable extended checks.");
    var flatJson = ScanScope.Serialize(["OU=A,DC=x", "OU=B,OU=A,DC=x"], recursive: false);
    Assert(!ScanScope.IsRecursive(flatJson) && ScanScope.Parse(flatJson).Count == 2 && ScanScope.IsRecursive(scopeJson) && ScanScope.IsRecursive(null),
        "Non-recursive OU scope must keep every selected OU and be detectable.");
    DiscoveryRunContext.Set(["OU=A,DC=x"], true, recursive: false);
    var scopeEnvironment = new Dictionary<string, string?>();
    DiscoveryRunContext.Apply(scopeEnvironment);
    Assert(scopeEnvironment["WindgrassBPA_DISCOVERY_SEARCHBASES"] == "[\"OU=A,DC=x\"]" && scopeEnvironment["WindgrassBPA_EXTENDED"] == "1" && scopeEnvironment["WindgrassBPA_DISCOVERY_SEARCHSCOPE"] == "OneLevel",
        "The scan scope must be passed to discovery scripts.");
    var askTokens = AskAiService.Tokens("Is user \"timd\" enabled?");
    Assert(askTokens.Contains("timd") && AskAiService.Preamble.Contains("All responses must relate to this application", StringComparison.Ordinal),
        "Ask AI must extract names and stage the fixed instruction.");
    Assert(AppVersion.Current == "2.18" && help.Contains("version 2.18", StringComparison.Ordinal) &&
        help.Contains("Latest changes", StringComparison.Ordinal) && help.Contains("README", StringComparison.Ordinal),
        "Help must show the running version, latest changes and embedded README.");
    var layoutParameters = ParameterView.FromDictionary(new Dictionary<string, object?>
    {
        ["Value"] = Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity()))),
        ["ChildContent"] = (RenderFragment)(builder =>
        {
            builder.OpenComponent<MainLayout>(0);
            builder.CloseComponent();
        })
    });
    var layout = await renderer.Dispatcher.InvokeAsync(async () =>
        (await renderer.RenderComponentAsync<CascadingValue<Task<AuthenticationState>>>(layoutParameters)).ToHtmlString());
    Assert(WebUtility.HtmlDecode(layout).Contains($"href=\"/help\">Help · v{AppVersion.Current}</a>", StringComparison.Ordinal),
        "The Help link must display the running application version.");
    Assert(!layout.Contains("Infrastructure overview", StringComparison.Ordinal) &&
        layout.Contains("READ-ONLY BY DESIGN", StringComparison.Ordinal) &&
        !layout.Contains("aria-label=\"Ask AI\"", StringComparison.Ordinal),
        "The header must use the requested branding and hide Ask AI from unauthorized users.");
    layoutParameters = ParameterView.FromDictionary(new Dictionary<string, object?>
    {
        ["Value"] = Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "admin")], "test")))),
        ["ChildContent"] = (RenderFragment)(builder => { builder.OpenComponent<MainLayout>(0); builder.CloseComponent(); })
    });
    var adminLayout = await renderer.Dispatcher.InvokeAsync(async () =>
        (await renderer.RenderComponentAsync<CascadingValue<Task<AuthenticationState>>>(layoutParameters)).ToHtmlString());
    Assert(adminLayout.Contains("placeholder=\"Ask AI\"", StringComparison.Ordinal),
        "Authorized users must be able to ask questions from the header.");
    var header = new MainLayout();
    var headerNavigation = new TestNavigationManager();
    var headerState = new AskAiNavigationState();
    typeof(MainLayout).GetProperty("Navigation", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(header, headerNavigation);
    typeof(MainLayout).GetProperty("Questions", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(header, headerState);
    typeof(MainLayout).GetField("question", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(header, "  private question  ");
    typeof(MainLayout).GetMethod("SubmitQuestion", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(header, null);
    Assert(headerState.Take() == "private question" && headerNavigation.Uri.EndsWith("/ask-ai", StringComparison.Ordinal) &&
        !headerNavigation.Uri.Contains("private", StringComparison.Ordinal),
        "Header submission must navigate without putting the question in the URL.");
}
foreach (var (component, route) in new[]
{
    (typeof(Assistant), "/assistant"), (typeof(AssistantSettings), "/assistant/settings"),
    (typeof(AssistantSettings), "/settings")
})
{
    Assert(component.GetCustomAttributes(typeof(RouteAttribute), false).Cast<RouteAttribute>()
        .Any(attribute => attribute.Template == route), $"The {route} route is missing.");
}
Assert(typeof(AssistantSettings).GetCustomAttributes(typeof(Microsoft.AspNetCore.Authorization.AuthorizeAttribute), false)
    .Cast<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>()
    .Any(attribute => attribute.Policy == "ConfigureWindgrassBPA"), "AI profile management must require administrator authorization.");
Assert(typeof(EventLogs).GetCustomAttributes(typeof(Microsoft.AspNetCore.Authorization.AuthorizeAttribute), false)
    .Cast<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>()
    .Any(attribute => attribute.Policy == "ConfigureWindgrassBPA"), "Event-log reports must require administrator authorization.");
Assert(typeof(Webhooks).GetCustomAttributes(typeof(Microsoft.AspNetCore.Authorization.AuthorizeAttribute), false)
    .Cast<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>()
    .Any(attribute => attribute.Policy == "ConfigureWindgrassBPA"), "SMTP settings and delivery history must require administrator authorization.");
Console.WriteLine("Passed discovery page rendering and intelligence route tests.");

if (OperatingSystem.IsWindows() && File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe")))
{
    var temporary = Path.Combine(Path.GetTempPath(), "WindgrassBPA-diagnostics-" + Guid.NewGuid().ToString("N"));
    var oldRoot = Environment.GetEnvironmentVariable("SystemRoot");
    var oldModules = Environment.GetEnvironmentVariable("PSModulePath");
    var oldPwsh = Environment.GetEnvironmentVariable("WindgrassBPA_PWSH_PATH");
    var oldFailure = Environment.GetEnvironmentVariable("WindgrassBPA_TEST_FAKE_FAILURE");
    try
    {
        var modules = Path.Combine(temporary, "System32", "WindowsPowerShell", "v1.0", "Modules");
        var ad = Path.Combine(modules, "ActiveDirectory");
        var gp = Path.Combine(modules, "GroupPolicy");
        Directory.CreateDirectory(ad);
        Directory.CreateDirectory(gp);
        await File.WriteAllTextAsync(Path.Combine(ad, "ActiveDirectory.psm1"), """
Write-Warning 'AD module warning'
Write-Host 'AD module host message'
function Get-ADDomain {}
function Get-ADUser {
    param($Filter, $Server, $ResultPageSize, $ResultSetSize, $Properties)
    if ($env:WindgrassBPA_TEST_FAKE_FAILURE) { throw 'Simulated AD failure' }
    Write-Warning 'AD user warning'
    [pscustomobject]@{ SamAccountName = 'testuser'; Enabled = $true }
}
Export-ModuleMember -Function Get-ADDomain, Get-ADUser
""");
        await File.WriteAllTextAsync(Path.Combine(gp, "GroupPolicy.psd1"),
            "@{ RootModule='GroupPolicy.psm1'; ModuleVersion='1.0'; GUID='8af9705c-d916-48c0-9cb1-50e1f00b2543'; FunctionsToExport=@('Get-GPOReport') }");
        await File.WriteAllTextAsync(Path.Combine(gp, "GroupPolicy.psm1"),
            "Write-Warning 'Group Policy warning'; Write-Host 'Group Policy host message'; function Get-GPOReport {}; Export-ModuleMember -Function Get-GPOReport");
        Environment.SetEnvironmentVariable("SystemRoot", temporary);
        Environment.SetEnvironmentVariable("PSModulePath", modules);
        Environment.SetEnvironmentVariable("WindgrassBPA_PWSH_PATH",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe"));
        Environment.SetEnvironmentVariable("WindgrassBPA_TEST_FAKE_FAILURE", null);
        var diagnostics = new CaptureLogger<PowerShellDiscoveryExecutor>();
        var realExecutor = new PowerShellDiscoveryExecutor(diagnostics);
        using var toolJson = JsonDocument.Parse(await realExecutor.ExecuteAsync(
            PowerShellDiscoveryCommand.ToolAvailability, "example.test", CancellationToken.None));
        Assert(toolJson.RootElement.EnumerateArray().Any(item => item.GetProperty("Name").GetString() == "Group Policy PowerShell module (GPMC)" &&
            item.GetProperty("Type").GetString() == "Optional - available"), "Warnings must not corrupt tool availability JSON.");
        var users = new List<string>();
        await foreach (var item in realExecutor.ExecuteItemsAsync(PowerShellDiscoveryCommand.Users, "example.test", CancellationToken.None))
            users.Add(item);
        Assert(users.Count == 1 && JsonDocument.Parse(users[0]).RootElement.GetProperty("SamAccountName").GetString() == "testuser",
            "Warnings must not corrupt streamed discovery records.");
        Assert(diagnostics.Messages.Any(m => m.Contains("Group Policy warning", StringComparison.Ordinal)) &&
            diagnostics.Messages.Any(m => m.Contains("AD user warning", StringComparison.Ordinal)),
            "Diagnostic messages must be recorded instead of silently discarded.");
        Environment.SetEnvironmentVariable("WindgrassBPA_TEST_FAKE_FAILURE", "1");
        async Task ReadFailedUsers()
        {
            await foreach (var _ in realExecutor.ExecuteItemsAsync(PowerShellDiscoveryCommand.Users, "example.test", CancellationToken.None)) { }
        }
        await ThrowsAsync<InvalidOperationException>(ReadFailedUsers);
        Console.WriteLine("Passed PowerShell diagnostic isolation and failure propagation.");
    }
    finally
    {
        Environment.SetEnvironmentVariable("SystemRoot", oldRoot);
        Environment.SetEnvironmentVariable("PSModulePath", oldModules);
        Environment.SetEnvironmentVariable("WindgrassBPA_PWSH_PATH", oldPwsh);
        Environment.SetEnvironmentVariable("WindgrassBPA_TEST_FAKE_FAILURE", oldFailure);
        if (Directory.Exists(temporary)) Directory.Delete(temporary, recursive: true);
    }
}

if (Environment.GetEnvironmentVariable("WindgrassBPA_TEST_DB") is { Length: > 0 } testDatabase)
{
    Assert(testDatabase.StartsWith("WindgrassBPA_Test_", StringComparison.Ordinal), "Unexpected test database.");
    var services = new ServiceCollection();
    services.AddInfrastructure($"Data Source=lpc:.\\{Environment.GetEnvironmentVariable("WindgrassBPA_TEST_SQL_INSTANCE") ?? "WindgrassBPA"};Initial Catalog={testDatabase};Integrated Security=True;Encrypt=False");
    using var provider = services.BuildServiceProvider();
    using var scope = provider.CreateScope();
    var database = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
    var installs = new ToolInstallationService(provider, new DatabaseConfigurationStatus(true));
    Assert(InstallableTools.ForDisplayName("dcdiag.exe") == InstallableTools.ActiveDirectory &&
        InstallableTools.ForDisplayName("Group Policy PowerShell module (GPMC)") == InstallableTools.GroupPolicy &&
        InstallableTools.ForDisplayName("nmap") is null, "Tool mappings must only expose supported Windows features.");
    await ThrowsAsync<ArgumentException>(() => installs.QueueAsync("arbitrary command", "administrator"));
    await ThrowsAsync<ArgumentException>(() => new WindowsToolInstaller().InstallAsync("arbitrary command", CancellationToken.None));
    await ThrowsAsync<ArgumentException>(() => installs.QueueAsync(InstallableTools.ActiveDirectory, ""));
    await installs.QueueAsync(InstallableTools.ActiveDirectory, "administrator");
    await ThrowsAsync<InvalidOperationException>(() => installs.QueueAsync(InstallableTools.ActiveDirectory, "administrator"));
    database.ToolInstallRequests.Add(new ToolInstallRequest
    {
        Tool = InstallableTools.GroupPolicy, Status = "Running", RequestedBy = "administrator", RequestedAtUtc = DateTimeOffset.UtcNow
    });
    await database.SaveChangesAsync();
    var toolInstaller = new FakeToolInstaller();
    using (var toolWorker = new ToolInstallBackgroundService(provider.GetRequiredService<IServiceScopeFactory>(),
        toolInstaller, Microsoft.Extensions.Logging.Abstractions.NullLogger<ToolInstallBackgroundService>.Instance))
    {
        await toolWorker.StartAsync(CancellationToken.None);
        async Task<ToolInstallRequest> WaitForTool(string tool, string status)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            while (true)
            {
                var request = (await installs.GetAsync(timeout.Token)).Single(r => r.Tool == tool);
                if (request.Status == status) return request;
                await Task.Delay(100, timeout.Token);
            }
        }
        Assert((await WaitForTool(InstallableTools.ActiveDirectory, "Completed")).Result == "Installed",
            "The helper must persist successful installation results.");
        Assert((await WaitForTool(InstallableTools.GroupPolicy, "Interrupted")).Result!.Contains("may still be installing", StringComparison.Ordinal),
            "Interrupted work must warn that Windows might still be installing.");
        await installs.QueueAsync(InstallableTools.GroupPolicy, "administrator");
        Assert((await WaitForTool(InstallableTools.GroupPolicy, "Failed")).Result == "Simulated install failure",
            "The helper must persist installation errors.");
        await toolWorker.StopAsync(CancellationToken.None);
    }
    var wizard = new SetupWizardService(scope.ServiceProvider, new DatabaseConfigurationStatus(true));
    Assert(!await wizard.IsCompleteAsync(), "A new installation must prompt for setup.");
    database.ScanSettings.Add(new ScanSettings { Id = 1, ScopeJson = "[\"OU=Staff,DC=example,DC=test\"]", ExtendedChecks = true });
    await database.SaveChangesAsync();
    await wizard.CompleteAsync();
    Assert(await wizard.IsCompleteAsync(), "Setup completion must persist.");
    var savedScope = await database.ScanSettings.AsNoTracking().SingleAsync();
    Assert(savedScope.ExtendedChecks && savedScope.ScopeJson!.Contains("OU=Staff", StringComparison.Ordinal),
        "Completing setup must preserve scan settings.");
    var domain = new Domain { DnsRoot = "example.test" };
    database.Domains.Add(domain);
    database.DiscoveryModuleSnapshots.Add(new DiscoveryModuleSnapshot
    {
        DomainId = domain.Id,
        Module = nameof(PowerShellDiscoveryCommand.Dns),
        LastAttemptAtUtc = DateTimeOffset.UtcNow,
        LastSuccessAtUtc = DateTimeOffset.UtcNow,
        DataJson = "[{\"Name\":\"example.test\",\"Type\":\"AD-integrated zone\",\"Detail\":null,\"Related\":null}]"
    });
    await database.SaveChangesAsync();
    {
        var server = new ComputerAccount { ObjectGuid = Guid.NewGuid(), DomainId = domain.Id,
            SamAccountName = "SERVER$", DistinguishedName = "CN=SERVER,DC=example,DC=test",
            DnsHostName = "server.example.test", OperatingSystem = "Windows Server 2022", Enabled = true };
        var workstation = new ComputerAccount { ObjectGuid = Guid.NewGuid(), DomainId = domain.Id,
            SamAccountName = "CLIENT$", DistinguishedName = "CN=CLIENT,DC=example,DC=test",
            DnsHostName = "client.example.test", OperatingSystem = "Windows 11", Enabled = true };
        database.Computers.AddRange(server, workstation);
        await database.SaveChangesAsync();
        var nmapServices = new ServiceCollection();
        nmapServices.AddLogging();
        nmapServices.AddInfrastructure($"Data Source=lpc:.\\{Environment.GetEnvironmentVariable("WindgrassBPA_TEST_SQL_INSTANCE") ?? "WindgrassBPA"};Initial Catalog={testDatabase};Integrated Security=True;Encrypt=False");
        nmapServices.AddSingleton(new DomainConfiguration(() => "example.test"));
        nmapServices.AddSingleton(new DatabaseConfigurationStatus(true));
        nmapServices.AddSingleton<MachineDomainJoinStatus>();
        nmapServices.AddSingleton<DiscoveryReadiness>();
        nmapServices.AddScoped<DiscoveryQueueService>();
        nmapServices.AddAuthorizationCore(options => options.AddPolicy("ConfigureWindgrassBPA", policy => policy.RequireRole("admin")));
        nmapServices.AddScoped<NmapScanService>();
        await using var nmapProvider = nmapServices.BuildServiceProvider();
        using var nmapScope = nmapProvider.CreateScope();
        var nmap = nmapScope.ServiceProvider.GetRequiredService<NmapScanService>();
        Assert((await nmap.ServersAsync()).Select(c => c.ObjectGuid).SequenceEqual([server.ObjectGuid]),
            "Only discovered Windows servers must be selectable.");
        await ThrowsAsync<ArgumentException>(() => nmap.QueueAsync(workstation.ObjectGuid));
        await nmap.QueueAsync(server.ObjectGuid);
        await ThrowsAsync<InvalidOperationException>(() => nmap.QueueAsync(server.ObjectGuid));
        server.Enabled = false;
        await database.SaveChangesAsync();
        var fakeNmap = new FakeNmapScanRunner();
        using var nmapWorker = new NmapScanBackgroundService(nmapProvider.GetRequiredService<IServiceScopeFactory>(), fakeNmap,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<NmapScanBackgroundService>.Instance);
        var processNmap = typeof(NmapScanBackgroundService).GetMethod("ProcessNextAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        Assert(await (Task<bool>)processNmap.Invoke(nmapWorker, [CancellationToken.None])!, "Expected a queued Nmap job.");
        Assert((await nmap.RecentAsync()).Single().Status == "Failed",
            "A target that is no longer eligible must fail before Nmap runs.");
        Assert(fakeNmap.Calls == 0, "Ineligible targets must never reach the scan runner.");
        server.Enabled = true;
        await database.SaveChangesAsync();
        await nmap.QueueAsync(server.ObjectGuid);
        Assert(await (Task<bool>)processNmap.Invoke(nmapWorker, [CancellationToken.None])!, "Expected a second Nmap job.");
        var completedNmap = (await nmap.RecentAsync()).First();
        Assert(completedNmap.Status == "Completed" && completedNmap.Result == "simulated scan" && fakeNmap.Calls == 1,
            "The worker must persist the result of a successful scan.");
        fakeNmap.Fail = true;
        await nmap.QueueAsync(server.ObjectGuid);
        Assert(await (Task<bool>)processNmap.Invoke(nmapWorker, [CancellationToken.None])!, "Expected a third Nmap job.");
        Assert((await nmap.RecentAsync()).First().Error == "Simulated Nmap failure",
            "The worker must persist scan errors.");
        await using (var historyRenderer = new HtmlRenderer(nmapProvider, nmapProvider.GetRequiredService<ILoggerFactory>()))
        {
            var historyParameters = ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                ["Value"] = Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity()))),
                ["ChildContent"] = (RenderFragment)(builder => { builder.OpenComponent<Scans>(0); builder.CloseComponent(); })
            });
            var history = await historyRenderer.Dispatcher.InvokeAsync(async () =>
                (await historyRenderer.RenderComponentAsync<CascadingValue<Task<AuthenticationState>>>(historyParameters)).ToHtmlString());
            Assert(history.Contains("server.example.test", StringComparison.Ordinal) &&
                history.Contains("href=\"/nmap-scans\"", StringComparison.Ordinal) &&
                history.Contains("Simulated Nmap failure", StringComparison.Ordinal),
                "Scan history must show manual Nmap target, status details and a result link.");
        }
        await database.NmapScans.ExecuteDeleteAsync();
        database.Computers.RemoveRange(server, workstation);
        await database.SaveChangesAsync();
    }
    var inventory = new DirectoryInventoryService(scope.ServiceProvider, new DatabaseConfigurationStatus(true),
        new DomainConfiguration(() => "example.test"));
    var snapshot = await inventory.GetModuleAsync("example.test", PowerShellDiscoveryCommand.Dns);
    Assert(snapshot?.Items.Count == 1 && snapshot.Items[0].Name == "example.test", "DNS inventory was not returned.");
    await ThrowsAsync<InvalidOperationException>(() => inventory.GetModuleAsync("other.test", PowerShellDiscoveryCommand.Dns));
    var executor = new FakeExecutor();
    var worker = new DiscoveryBackgroundService(scope.ServiceProvider.GetRequiredService<IServiceScopeFactory>(),
        executor, Microsoft.Extensions.Logging.Abstractions.NullLogger<DiscoveryBackgroundService>.Instance);
    var collect = typeof(DiscoveryBackgroundService).GetMethod("CollectModuleAsync", BindingFlags.Instance | BindingFlags.NonPublic)
        ?? throw new InvalidOperationException("Could not locate module collection.");
    async Task<bool> Collect() => await (Task<bool>)collect.Invoke(worker,
        [database, domain.Id, domain.DnsRoot, PowerShellDiscoveryCommand.Dns, CancellationToken.None])!;
    Assert(await Collect(), "Successful module collection failed.");
    var successful = await inventory.GetModuleAsync("example.test", PowerShellDiscoveryCommand.Dns);
    executor.Fail = true;
    Assert(!await Collect(), "A failed module was reported as successful.");
    var failed = await inventory.GetModuleAsync("example.test", PowerShellDiscoveryCommand.Dns);
    Assert(failed?.Error == "Simulated module failure" &&
        failed.LastSuccessAtUtc == successful?.LastSuccessAtUtc &&
        failed.Items[0].Name == "example.test", "Failure did not preserve the last successful snapshot.");
    executor.Fail = false;
    executor.Json = "[{\"Name\":\"Group Policy\",\"Type\":\"Optional - unavailable\",\"Detail\":\"not installed\"}]";
    async Task<bool> CollectTools() => await (Task<bool>)collect.Invoke(worker,
        [database, domain.Id, domain.DnsRoot, PowerShellDiscoveryCommand.ToolAvailability, CancellationToken.None])!;
    Assert(await CollectTools(), "Tool status collection failed.");
    Assert((await inventory.GetModuleAsync("example.test", PowerShellDiscoveryCommand.ToolAvailability))?.Items[0].Type == "Optional - unavailable",
        "A missing tool must be reported.");
    executor.Json = "[{\"Name\":\"Group Policy\",\"Type\":\"Optional - available\",\"Detail\":\"loaded\"}]";
    Assert(await CollectTools(), "Tool status refresh failed.");
    Assert((await inventory.GetModuleAsync("example.test", PowerShellDiscoveryCommand.ToolAvailability))?.Items[0].Type == "Optional - available",
        "A later tool check must replace the missing result.");
    await database.DiscoveryModuleSnapshots.Where(s => s.DomainId == domain.Id && s.Module == nameof(PowerShellDiscoveryCommand.ToolAvailability))
        .ExecuteUpdateAsync(s => s.SetProperty(x => x.DataJson,
            "[{\"Name\":\"Group Policy PowerShell module (GPMC)\",\"Type\":\"Optional - unavailable\",\"Detail\":\"not installed\"}]"));
    var toolsUi = new ServiceCollection();
    toolsUi.AddLogging();
    toolsUi.AddInfrastructure($"Data Source=lpc:.\\{Environment.GetEnvironmentVariable("WindgrassBPA_TEST_SQL_INSTANCE") ?? "WindgrassBPA"};Initial Catalog={testDatabase};Integrated Security=True;Encrypt=False");
    toolsUi.AddSingleton<NavigationManager>(new TestNavigationManager());
    toolsUi.AddSingleton(new DomainConfiguration(() => "example.test"));
    toolsUi.AddSingleton<MachineDomainJoinStatus>();
    toolsUi.AddSingleton<DiscoveryReadiness>();
    toolsUi.AddSingleton<AuthenticationStateProvider>(new TestAuthenticationStateProvider());
    toolsUi.AddScoped<DirectoryInventoryService>();
    toolsUi.AddScoped<ToolInstallationService>();
    await using (var toolsProvider = toolsUi.BuildServiceProvider())
    await using (var toolsRenderer = new HtmlRenderer(toolsProvider, toolsProvider.GetRequiredService<ILoggerFactory>()))
    {
        var toolsHtml = await toolsRenderer.Dispatcher.InvokeAsync(async () =>
            (await toolsRenderer.RenderComponentAsync<MissingTools>()).ToHtmlString());
        Assert(toolsHtml.Contains("Install module", StringComparison.Ordinal) &&
            toolsHtml.Contains("Simulated install failure", StringComparison.Ordinal),
            "The tools page must show an installation action and the result of a failed request.");
    }
    await database.Database.ExecuteSqlRawAsync(
        "CREATE TABLE dbo.ApplicationSettings (Id int NOT NULL PRIMARY KEY, DomainName nvarchar(253) NULL); " +
        "INSERT INTO dbo.ApplicationSettings (Id, DomainName) VALUES (1, N'example.test');");
    var sqlConnection = $"Data Source=lpc:.\\{Environment.GetEnvironmentVariable("WindgrassBPA_TEST_SQL_INSTANCE") ?? "WindgrassBPA"};Initial Catalog={testDatabase};Integrated Security=True;Encrypt=False";
    Assert(typeof(SetupWizard).GetCustomAttribute<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>()?.Policy == "ConfigureWindgrassBPA" &&
        typeof(MissingTools).GetCustomAttribute<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>()?.Policy == "ConfigureWindgrassBPA",
        "Setup and tool status must require setup-administrator access.");
    await database.ScanSettings.Where(s => s.Id == 1).ExecuteUpdateAsync(setters => setters.SetProperty(s => s.SetupCompleted, false));
    var setupUi = new ServiceCollection();
    setupUi.AddLogging();
    setupUi.AddInfrastructure(sqlConnection);
    setupUi.AddSingleton(new DomainConfiguration(() => "example.test"));
    setupUi.AddSingleton<NavigationManager>(new TestNavigationManager());
    setupUi.AddScoped<SetupWizardService>();
    setupUi.AddScoped<ScheduleService>();
    await using (var setupProvider = setupUi.BuildServiceProvider())
    await using (var setupRenderer = new HtmlRenderer(setupProvider, setupProvider.GetRequiredService<ILoggerFactory>()))
    {
        var editor = new WindgrassBPA.Web.Components.Shared.ScheduleEditor();
        void SetEditorProperty(string name, object value) => editor.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(editor, value);
        SetEditorProperty("Schedules", setupProvider.GetRequiredService<ScheduleService>());
        SetEditorProperty("DatabaseStatus", setupProvider.GetRequiredService<DatabaseConfigurationStatus>());
        SetEditorProperty("Logger", setupProvider.GetRequiredService<ILogger<WindgrassBPA.Web.Components.Shared.ScheduleEditor>>());
        var initializeEditor = editor.GetType().GetMethod("OnParametersSetAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var minutesField = editor.GetType().GetField("minutes", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await (Task)initializeEditor.Invoke(editor, null)!;
        minutesField.SetValue(editor, 60);
        await (Task)initializeEditor.Invoke(editor, null)!;
        Assert((int)minutesField.GetValue(editor)! == 60, "A parent render must not discard an edited wizard schedule.");
        Assert(await editor.SaveForWizardAsync() && (await setupProvider.GetRequiredService<ScheduleService>().GetAsync(null))?.IntervalMinutes == 60,
            "Continuing the wizard must save the changed schedule.");
        minutesField.SetValue(editor, 0);
        Assert(await editor.SaveForWizardAsync(), "The wizard schedule must be reusable after saving.");
        async Task<string> Prompt() => await setupRenderer.Dispatcher.InvokeAsync(async () =>
            (await setupRenderer.RenderComponentAsync<WindgrassBPA.Web.Components.Shared.SetupPrompt>()).ToHtmlString());
        Assert((await Prompt()).Contains("First-time setup", StringComparison.Ordinal), "Incomplete setup must show the wizard.");
        var wizardHtml = await setupRenderer.Dispatcher.InvokeAsync(async () =>
            (await setupRenderer.RenderComponentAsync<SetupWizard>()).ToHtmlString());
        Assert(wizardHtml.Contains("Scan schedule", StringComparison.Ordinal) && wizardHtml.Contains("Next", StringComparison.Ordinal),
            "The wizard must begin with scan scheduling.");
        await wizard.CompleteAsync();
        Assert(!(await Prompt()).Contains("First-time setup", StringComparison.Ordinal), "Completed setup must not prompt again.");
    }
    database.DiscoveryModuleSnapshots.Add(new DiscoveryModuleSnapshot
    {
        DomainId = domain.Id, Module = nameof(PowerShellDiscoveryCommand.DomainControllers),
        LastAttemptAtUtc = DateTimeOffset.UtcNow, LastSuccessAtUtc = DateTimeOffset.UtcNow,
        DataJson = "[{\"Name\":\"dc1.example.test\",\"Type\":\"Domain controller\"},{\"Name\":\"dc2.example.test\",\"Type\":\"Domain controller\"}]"
    });
    await database.SaveChangesAsync();
    var reportDomainConfig = new DomainConfiguration(() => "example.test");
    var eventReports = new EventLogReportService(scope.ServiceProvider, new DatabaseConfigurationStatus(true), reportDomainConfig);
    var email = new SmtpReportingService(scope.ServiceProvider, new DatabaseConfigurationStatus(true));
    var smtpConfig = new SmtpConfiguration("smtp.example.test", 587, true, "from@example.test",
        "alerts@example.test", "smtp-user", "alice", "Domain Admins");
    await ThrowsAsync<ArgumentException>(() => email.SaveAsync(smtpConfig with { UseTls = false }, "test-password"));
    await ThrowsAsync<ArgumentException>(() => email.SaveAsync(smtpConfig, null));
    await email.SaveAsync(smtpConfig, "test-password");
    await email.SaveAsync(smtpConfig, null);
    Assert((await email.GetAsync())?.Host == smtpConfig.Host &&
        !(await database.SmtpSettings.AsNoTracking().SingleAsync()).ProtectedPassword!.Contains("test-password", StringComparison.Ordinal),
        "SMTP settings must preserve and protect the password.");
    await ThrowsAsync<ArgumentException>(() => email.SaveAsync(smtpConfig with { Host = "other.example.test" }, null));
    await email.QueueTestAsync();
    var fakeSender = new FakeSmtpSender();
    var mailWorker = new SmtpDeliveryBackgroundService(scope.ServiceProvider.GetRequiredService<IServiceScopeFactory>(),
        fakeSender, Microsoft.Extensions.Logging.Abstractions.NullLogger<SmtpDeliveryBackgroundService>.Instance);
    var processEmail = typeof(SmtpDeliveryBackgroundService).GetMethod("ProcessAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
    var testDelivery = await database.EmailDeliveries.SingleAsync();
    fakeSender.Fail = true;
    for (var attempt = 0; attempt < 5; attempt++)
        await (Task)processEmail.Invoke(mailWorker, [database, testDelivery, CancellationToken.None])!;
    Assert(testDelivery.Status == "Failed" && testDelivery.Attempts == 5 && testDelivery.Error is not null,
        "Repeated SMTP errors must be visible and eventually stop retrying.");
    await email.RetryAsync(testDelivery.Id);
    await database.Entry(testDelivery).ReloadAsync();
    fakeSender.Fail = false;
    await (Task)processEmail.Invoke(mailWorker, [database, testDelivery, CancellationToken.None])!;
    Assert(testDelivery.Status == "Sent" && fakeSender.Calls == 6, "A retried email must be delivered.");
    var hooks = new WebhookService(scope.ServiceProvider, new DatabaseConfigurationStatus(true));
    var hookA = await hooks.CreateAsync("Discord");
    var hookB = await hooks.DuplicateAsync(hookA.Id);
    Assert(hookA.Name != hookB.Name && !hookB.Enabled, "A duplicated webhook must get a unique name and start disabled.");
    await ThrowsAsync<ArgumentException>(() => hooks.SaveAsync(hookB with { Name = hookA.Name }, null));
    await ThrowsAsync<ArgumentException>(() => hooks.SaveAsync(hookA with { Enabled = true }, null));
    await ThrowsAsync<ArgumentException>(() => hooks.SaveAsync(hookA, "not a url"));
    await hooks.SaveAsync(hookA with { Name = "Discord - Alerts", Enabled = true }, "https://discord.example.test/api/webhooks/1/secret-token");
    var savedHook = (await hooks.ListAsync()).Single(h => h.Id == hookA.Id);
    var storedHook = await database.WebhookEndpoints.AsNoTracking().SingleAsync(h => h.Id == hookA.Id);
    Assert(savedHook.HasSecret && savedHook.Enabled && storedHook.ProtectedSecret is not null &&
        !storedHook.ProtectedSecret.Contains("secret-token", StringComparison.Ordinal), "Webhook secrets must be stored protected.");
    await ThrowsAsync<ArgumentException>(() => email.SaveAlertsAsync("alice", "Domain Admins", hookB.Id));
    await email.SaveAlertsAsync("alice", "Domain Admins", hookA.Id);
    var hookAlertMembers = new List<DiscoveryItem> { new("CN=Carol", "Direct", "Domain Admins", "CN=Admins,DC=example,DC=test") };
    await (Task)typeof(DiscoveryBackgroundService).GetMethod("QueueGroupChangeAlertAsync", BindingFlags.Static | BindingFlags.NonPublic)!
        .Invoke(null, [database, new List<DiscoveryItem>(), hookAlertMembers, CancellationToken.None])!;
    await database.SaveChangesAsync();
    var hookDelivery = await database.EmailDeliveries.SingleAsync(d => d.WebhookId == hookA.Id && d.Subject.Contains("sensitive group"));
    var fakeHook = new FakeWebhookSender();
    var hookWorker = new SmtpDeliveryBackgroundService(scope.ServiceProvider.GetRequiredService<IServiceScopeFactory>(),
        fakeSender, Microsoft.Extensions.Logging.Abstractions.NullLogger<SmtpDeliveryBackgroundService>.Instance, fakeHook);
    await (Task)processEmail.Invoke(hookWorker, [database, hookDelivery, CancellationToken.None])!;
    Assert(hookDelivery.Status == "Sent" && fakeHook.Calls == 1 && fakeSender.Calls == 6 && fakeHook.Last!.StartsWith("Added: CN=Carol", StringComparison.Ordinal),
        "Alerts for a chosen webhook must be delivered through it and not by email.");
    var questions = new AutomatedQuestionService(scope.ServiceProvider, new DatabaseConfigurationStatus(true), reportDomainConfig);
    await ThrowsAsync<ArgumentException>(() => questions.SaveAsync(null, "", hookA.Id, 5, true));
    await ThrowsAsync<ArgumentException>(() => questions.SaveAsync(null, "Question", hookB.Id, 5, true));
    await ThrowsAsync<ArgumentException>(() => questions.SaveAsync(null, "Question", hookA.Id, 7, true));
    await questions.SaveAsync(null, "How many locked accounts?", hookA.Id, 5, true);
    var scheduledQuestion = (await questions.ListAsync()).Single();
    await database.AutomatedQuestions.Where(q => q.Id == scheduledQuestion.Id)
        .ExecuteUpdateAsync(s => s.SetProperty(q => q.NextRunAtUtc, DateTimeOffset.UtcNow.AddMinutes(-1)));
    var questionServices = new ServiceCollection();
    questionServices.AddInfrastructure(sqlConnection);
    questionServices.AddSingleton(reportDomainConfig);
    var questionAnswerer = new FakeAutomatedAnswerer();
    questionServices.AddSingleton<IAutomatedQuestionAnswerer>(questionAnswerer);
    await using (var questionProvider = questionServices.BuildServiceProvider())
    {
        var questionWorker = new AutomatedQuestionBackgroundService(questionProvider.GetRequiredService<IServiceScopeFactory>(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AutomatedQuestionBackgroundService>.Instance);
        var processQuestion = typeof(AutomatedQuestionBackgroundService).GetMethod("ProcessNextAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        async Task<bool> ProcessQuestion() => await (Task<bool>)processQuestion.Invoke(questionWorker, [CancellationToken.None])!;
        Assert(await ProcessQuestion(), "A due question must run.");
        var firstResult = (await questions.ListAsync()).Single();
        Assert(!firstResult.Running && firstResult.LastError is null && firstResult.NextRunAtUtc > DateTimeOffset.UtcNow &&
            await database.EmailDeliveries.AsNoTracking().AnyAsync(d => d.WebhookId == hookA.Id && d.Body.Contains("Test answer")),
            "A successful question must queue its answer and advance its schedule.");
        await database.AutomatedQuestions.Where(q => q.Id == scheduledQuestion.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(q => q.NextRunAtUtc, DateTimeOffset.UtcNow.AddMinutes(-1)));
        questionAnswerer.Fail = true;
        Assert(await ProcessQuestion() && (await questions.ListAsync()).Single().LastError == "Test AI failure",
            "AI failures must be recorded and not leave the question running.");
        await database.AutomatedQuestions.Where(q => q.Id == scheduledQuestion.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(q => q.NextRunAtUtc, DateTimeOffset.UtcNow.AddMinutes(-1)));
        await hooks.SaveAsync(savedHook with { Enabled = false }, null);
        Assert(await ProcessQuestion() && (await questions.ListAsync()).Single().LastError!.Contains("disabled"),
            "A disabled webhook must prevent and report a scheduled question.");
        var queuedAnswer = await database.EmailDeliveries.SingleAsync(d => d.WebhookId == hookA.Id && d.Subject == "Windgrass BPA automated question");
        await (Task)processEmail.Invoke(hookWorker, [database, queuedAnswer, CancellationToken.None])!;
        Assert(queuedAnswer.Status == "Pending" && queuedAnswer.Error!.Contains("disabled") && fakeHook.Calls == 1,
            "A webhook disabled after a question was queued must not receive the answer.");
        await questions.DeleteAsync(scheduledQuestion.Id);
    }
    await hooks.QueueTestAsync(hookA.Id);
    await hooks.DeleteAsync(hookA.Id);
    Assert((await email.GetAsync())?.AlertWebhookId is null, "Deleting the alert webhook must fall back to email.");
    await database.EmailDeliveries.Where(d => d.WebhookId != null).ExecuteDeleteAsync();
    await hooks.DeleteAsync(hookB.Id);
    database.ChangeTracker.Clear();
    {
        FrameworkControl Ctl(string key, string op, string expected, string profile = "DC") =>
            new() { FrameworkId = "f", ControlId = "1", Title = "t", EvidenceKey = key, Operator = op, Expected = expected, Profile = profile };
        var evidence = new List<DiscoveryItem> { new("smb:Sign", "dc1.example.test", "True", ""), new("smb:Sign", "dc2.example.test", "False", ""),
            new("domain:MinPasswordLength", "Domain", "12", ""), new("reg:x!y", "dc1.example.test", "<absent>", ""), new("reg:e!e", "dc1.example.test", "<error>", "denied") };
        Assert(ComplianceEvaluator.Evaluate(Ctl("smb:Sign", "eq", "True"), evidence).Status == ControlStatus.Fail, "One failing domain controller must fail a DC control.");
        Assert(ComplianceEvaluator.Evaluate(Ctl("domain:MinPasswordLength", "ge", "14", "Domain"), evidence).Status == ControlStatus.Fail &&
            ComplianceEvaluator.Evaluate(Ctl("domain:MinPasswordLength", "ge", "12", "Domain"), evidence).Status == ControlStatus.Pass, "Numeric comparisons must be applied.");
        Assert(ComplianceEvaluator.Evaluate(Ctl("reg:x!y", "absent", ""), evidence).Status == ControlStatus.Pass &&
            ComplianceEvaluator.Evaluate(Ctl("reg:x!y", "eq", "1"), evidence).Status == ControlStatus.Fail, "Absent values must satisfy only the absent operator.");
        Assert(ComplianceEvaluator.Evaluate(Ctl("reg:e!e", "eq", "1"), evidence).Status == ControlStatus.NotAssessed &&
            ComplianceEvaluator.Evaluate(Ctl("missing", "eq", "1"), evidence).Status == ControlStatus.NotAssessed &&
            ComplianceEvaluator.Evaluate(Ctl("", "eq", ""), evidence).Status == ControlStatus.Manual &&
            ComplianceEvaluator.Evaluate(Ctl("smb:Sign", "eq", "True", "MemberServer"), evidence).Status == ControlStatus.NotApplicable,
            "Errors, missing evidence, manual controls and unscanned profiles must not be scored.");
        var partial = new List<DiscoveryItem> { new("collection:target", "dc1.example.test", "DC", ""),
            new("collection:target", "dc2.example.test", "DC", ""),
            new("reg:test!value", "dc1.example.test", "1", "") };
        Assert(ComplianceEvaluator.Evaluate(Ctl("reg:test!value", "eq", "1"), partial).Status == ControlStatus.NotAssessed,
            "A passing value must not hide a missing DC's evidence.");
        partial.Add(new("reg:test!value", "dc2.example.test", "<error>", "Access denied"));
        Assert(ComplianceEvaluator.Evaluate(Ctl("reg:test!value", "eq", "1"), partial).Status == ControlStatus.NotAssessed,
            "A passing value must not hide a DC collection error.");
        partial.Add(new("reg:test!value", "dc2.example.test", "0", ""));
        Assert(ComplianceEvaluator.Evaluate(Ctl("reg:test!value", "eq", "1"), partial).Status == ControlStatus.Fail,
            "A failing DC must still fail when another result is unavailable.");
        var delegation = ComplianceCatalog.Starter.Single(c => c.ControlId == "WG-051");
        var delegationResult = ComplianceEvaluator.Evaluate(delegation,
            [new("delegation:count", "Domain", "1", ""), new("delegation:object", "Domain", "CN=Server: unconstrained", "")]);
        Assert(delegationResult.Status == ControlStatus.Manual && delegationResult.Observed.Contains("CN=Server", StringComparison.Ordinal),
            "Delegation inventory must assist review without claiming approval.");
        var parsed = ControlCsv.Parse("f", "\uFEFFControlId,Title,Profile,EvidenceKey,Operator,Expected,Severity\r\n1.1,\"Signing, required\",DC,smb:Sign,eq,True,High\r\n1.2,Manual check,,,,,\r\n");
        Assert(parsed.Errors.Count == 0 && parsed.Controls.Count == 2 && parsed.Controls[0].Title == "Signing, required" && parsed.Controls[1].EvidenceKey == "",
            "Controls CSV must parse quoted values and default blank columns.");
        Assert(ControlCsv.Parse("f", "ControlId,Title,Operator\n1,t,bogus\n2,t,eq\n").Errors.Count == 1 && ControlCsv.Parse("f", "Foo\n1").Errors.Count == 1,
            "Invalid operators and headers must be rejected.");
        var compliance = new ComplianceService(scope.ServiceProvider.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>(), new DomainConfiguration(() => "example.test"));
        foreach (var control in parsed.Controls) control.FrameworkId = "test-fw";
        await compliance.ImportAsync("test-fw", parsed.Controls);
        Assert(await compliance.CountImportedAsync("test-fw") == 2, "Imported controls must be stored.");
        await compliance.ImportAsync("test-fw", parsed.Controls.Take(1).Select(c => new FrameworkControl { FrameworkId = "test-fw", ControlId = c.ControlId, Title = c.Title }).ToList());
        Assert(await compliance.CountImportedAsync("test-fw") == 1, "Re-importing must replace earlier controls.");
        await compliance.ClearImportedAsync("test-fw");
    }
    var groupAlert = typeof(DiscoveryBackgroundService).GetMethod("QueueGroupChangeAlertAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
    var previousMembers = new List<DiscoveryItem> { new("CN=Alice", "Direct", "Domain Admins", "CN=Admins,DC=example,DC=test") };
    var nextMembers = new List<DiscoveryItem> { new("CN=Bob", "Direct", "Domain Admins", "CN=Admins,DC=example,DC=test"),
        new("CN=Other", "Direct", "Not watched", "CN=Other,DC=example,DC=test") };
    await (Task)groupAlert.Invoke(null, [database, previousMembers, nextMembers, CancellationToken.None])!;
    await database.SaveChangesAsync();
    var membershipAlert = await database.EmailDeliveries.SingleAsync(d => d.Subject.Contains("sensitive group"));
    Assert(membershipAlert.Body.Contains("Added: CN=Bob", StringComparison.Ordinal) &&
        membershipAlert.Body.Contains("Removed: CN=Alice", StringComparison.Ordinal) &&
        !membershipAlert.Body.Contains("CN=Other", StringComparison.Ordinal), "Only watched direct membership changes must be reported.");
    await (Task)groupAlert.Invoke(null, [database, nextMembers, nextMembers, CancellationToken.None])!;
    await database.SaveChangesAsync();
    Assert(await database.EmailDeliveries.CountAsync(d => d.Subject.Contains("sensitive group")) == 1,
        "Unchanged membership must not generate another alert.");
    await ThrowsAsync<ArgumentException>(() => eventReports.SaveReportAsync(null, "Report", ["unknown.example.test"], "Security", "4740", "1h"));
    await eventReports.SaveReportAsync(null, "Lockouts", ["dc1.example.test", "dc2.example.test"], "Security", "4740,4625", "1h",
        emailOnCompletion: true);
    var savedReport = (await eventReports.GetReportsAsync()).Single();
    await ThrowsAsync<InvalidOperationException>(() => eventReports.QueueAsync(savedReport.Id));
    const string eventTestPassword = "not-a-real-password-for-testing";
    await ThrowsAsync<ArgumentException>(() => eventReports.SaveCredentialAsync("invalid", eventTestPassword));
    await eventReports.SaveCredentialAsync(@"TESTDOMAIN\dan", eventTestPassword);
    await eventReports.SaveCredentialAsync(@"TESTDOMAIN\dan", eventTestPassword);
    Assert(await eventReports.GetCredentialAccountAsync() == @"TESTDOMAIN\dan" &&
        !(await database.EventLogCredentials.AsNoTracking().SingleAsync()).ProtectedPassword.Contains(eventTestPassword, StringComparison.Ordinal),
        "Event-log credentials must be protected and the account must be retrievable.");
    await database.Database.OpenConnectionAsync();
    try
    {
        await database.Database.ExecuteSqlRawAsync("""
            CREATE USER [WindgrassBPA_TestWeb] WITHOUT LOGIN;
            GRANT SELECT ON dbo.EventLogCredentials (Id, Account) TO [WindgrassBPA_TestWeb];
            GRANT INSERT, UPDATE ON dbo.EventLogCredentials TO [WindgrassBPA_TestWeb];
            GRANT SELECT ON dbo.SmtpSettings (Id, Host, Port, UseTls, FromAddress, Recipients, UserName, LockedAccounts, SensitiveGroups, AlertWebhookId) TO [WindgrassBPA_TestWeb];
            GRANT INSERT, UPDATE ON dbo.SmtpSettings TO [WindgrassBPA_TestWeb];
            EXECUTE AS USER = 'WindgrassBPA_TestWeb';
            """);
        var limitedServices = new ServiceCollection();
        limitedServices.AddDbContextFactory<WindgrassBPADbContext>(options => options.UseSqlServer(database.Database.GetDbConnection()));
        using var limitedProvider = limitedServices.BuildServiceProvider();
        var limitedReports = new EventLogReportService(limitedProvider, new DatabaseConfigurationStatus(true), reportDomainConfig);
        Assert(await limitedReports.GetCredentialAccountAsync() == @"TESTDOMAIN\dan", "The web account must be able to read the account name.");
        await limitedReports.SaveCredentialAsync(@"TESTDOMAIN\dan", eventTestPassword);
        await ThrowsAsync<Microsoft.Data.SqlClient.SqlException>(() =>
            database.Database.ExecuteSqlRawAsync("SELECT ProtectedPassword FROM dbo.EventLogCredentials"));
        var limitedEmail = new SmtpReportingService(limitedProvider, new DatabaseConfigurationStatus(true));
        Assert((await limitedEmail.GetAsync())?.UserName == "smtp-user", "The web account must read SMTP metadata.");
        await limitedEmail.SaveAsync(smtpConfig, null);
        await ThrowsAsync<Microsoft.Data.SqlClient.SqlException>(() =>
            database.Database.ExecuteSqlRawAsync("SELECT ProtectedPassword FROM dbo.SmtpSettings"));
        await database.Database.ExecuteSqlRawAsync("REVERT");
    }
    finally { await database.Database.CloseConnectionAsync(); }
    await eventReports.QueueAsync(savedReport.Id);
    await eventReports.SaveReportAsync(savedReport.Id, "Changed", ["dc1.example.test"], "System", "1", "1d");
    var queuedRun = await database.EventLogRuns.SingleAsync();
    Assert(queuedRun.ReportName == "Lockouts" && queuedRun.LogName == "Security" && queuedRun.EventIds == "4625,4740" && queuedRun.EmailOnCompletion,
        "Queued reports must preserve their original configuration.");
    var eventServices = new ServiceCollection();
    eventServices.AddLogging();
    eventServices.AddInfrastructure(sqlConnection);
    eventServices.AddSingleton(reportDomainConfig);
    eventServices.AddScoped<EventLogReportService>();
    var fakeCollector = new FakeEventCollector();
    await using (var eventProvider = eventServices.BuildServiceProvider())
    await using (var eventScope = eventProvider.CreateAsyncScope())
    {
        var eventWorker = new EventLogBackgroundService(eventProvider.GetRequiredService<IServiceScopeFactory>(), fakeCollector,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<EventLogBackgroundService>.Instance);
        var processReport = typeof(EventLogBackgroundService).GetMethod("ProcessAsync", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("Could not locate event report processor.");
        await (Task)processReport.Invoke(eventWorker, [eventScope.ServiceProvider, database, queuedRun, CancellationToken.None])!;
    }
    Assert(queuedRun.Status == "Partial" && queuedRun.Error!.Contains("dc2.example.test", StringComparison.Ordinal) &&
        queuedRun.ResultsJson!.Contains("event-end-marker", StringComparison.Ordinal) && fakeCollector.Calls == 2 &&
        fakeCollector.Ids!.SequenceEqual([4625, 4740]) && fakeCollector.Account == @"TESTDOMAIN\dan",
        "The worker must collect using the saved credential and report per-controller failures.");
    var reportEmail = await database.EmailDeliveries.SingleAsync(d => d.Id == queuedRun.Id);
    Assert(reportEmail.Status == "Pending" && reportEmail.Body.Contains("event-end-marker", StringComparison.Ordinal) &&
        reportEmail.Body.Contains("dc2.example.test", StringComparison.Ordinal),
        "Report email must contain collected events and partial failures.");
    fakeCollector.Xml = "<Event><EventData><Data Name=\"TargetUserName\">alice</Data><Data Name=\"CallerComputerName\">PC-01</Data></EventData></Event>";
    var sourceServices = new ServiceCollection();
    sourceServices.AddInfrastructure(sqlConnection);
    sourceServices.AddSingleton(reportDomainConfig);
    sourceServices.AddScoped<EventLogReportService>();
    sourceServices.AddSingleton<IEventLogCollector>(fakeCollector);
    using (var sourceProvider = sourceServices.BuildServiceProvider())
    {
        var sourceWorker = new SmtpDeliveryBackgroundService(sourceProvider.GetRequiredService<IServiceScopeFactory>(),
            fakeSender, Microsoft.Extensions.Logging.Abstractions.NullLogger<SmtpDeliveryBackgroundService>.Instance);
        var sourceMethod = typeof(SmtpDeliveryBackgroundService).GetMethod("FindLockoutSourceAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var source = await (Task<string>)sourceMethod.Invoke(sourceWorker,
            [database, new EmailDelivery { Subject = "test", Body = "", Recipients = "alerts@example.test", LockAccount = "alice" }, CancellationToken.None])!;
        Assert(source.Contains("PC-01", StringComparison.Ordinal), "Lockout source must be extracted from matching event 4740.");
    }
    var schedules = new ScheduleService(scope.ServiceProvider, new DatabaseConfigurationStatus(true), reportDomainConfig);
    await schedules.SaveAsync(savedReport.Id, 5);
    var nextReport = (await schedules.UpcomingReportsAsync()).Single();
    Assert(nextReport.Name == "Changed", "Upcoming schedules must show the saved report name.");
    var dueSchedule = await database.TaskSchedules.SingleAsync();
    dueSchedule.NextRunAtUtc = DateTimeOffset.UtcNow.AddMinutes(-11);
    await database.SaveChangesAsync();
    var processSchedule = typeof(ScheduleBackgroundService).GetMethod("ProcessAsync", BindingFlags.Static | BindingFlags.NonPublic)
        ?? throw new InvalidOperationException("Could not locate schedule processor.");
    var schedulingServices = new ServiceCollection().AddSingleton(reportDomainConfig).BuildServiceProvider();
    var now = DateTimeOffset.UtcNow;
    await (Task)processSchedule.Invoke(null, [schedulingServices, database, dueSchedule, now, CancellationToken.None])!;
    Assert(dueSchedule.NextRunAtUtc > now && await database.EventLogRuns.CountAsync(r => r.Status == "Queued") == 1,
        "A due report must queue once and advance to a future occurrence.");
    dueSchedule.NextRunAtUtc = now.AddMinutes(-1);
    await database.SaveChangesAsync();
    await (Task)processSchedule.Invoke(null, [schedulingServices, database, dueSchedule, now, CancellationToken.None])!;
    Assert(dueSchedule.LastError!.Contains("already queued", StringComparison.Ordinal) &&
        await database.EventLogRuns.CountAsync(r => r.Status == "Queued") == 1,
        "An already queued report must not be queued again.");
    await schedules.SaveAsync(savedReport.Id, 0);
    Assert(await schedules.GetAsync(savedReport.Id) is null, "Disabling a schedule must remove it.");
    schedulingServices.Dispose();
    var barrier = new BlockingReaderInterceptor();
    var concurrentServices = new ServiceCollection();
    concurrentServices.AddSingleton(new DatabaseConfigurationStatus(true));
    concurrentServices.AddSingleton(new DomainConfiguration(() => "example.test"));
    concurrentServices.AddDbContextFactory<WindgrassBPADbContext>(options => options.UseSqlServer(sqlConnection).AddInterceptors(barrier));
    concurrentServices.AddScoped<DirectoryInventoryService>();
    await using (var concurrentProvider = concurrentServices.BuildServiceProvider())
    await using (var concurrentScope = concurrentProvider.CreateAsyncScope())
    {
        var concurrentInventory = concurrentScope.ServiceProvider.GetRequiredService<DirectoryInventoryService>();
        var firstQuery = concurrentInventory.GetUsersAsync();
        await barrier.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        try
        {
            var secondQuery = concurrentInventory.GetComputersAsync();
            Assert((await secondQuery.WaitAsync(TimeSpan.FromSeconds(10))).Count == 0,
                "Concurrent inventory reads should return empty results.");
        }
        finally
        {
            barrier.Release.TrySetResult();
            await firstQuery;
        }
    }
    var otherDomain = new Domain { DnsRoot = "other.test" };
    database.Domains.Add(otherDomain);
    database.Users.AddRange(
        new UserAccount { ObjectGuid = Guid.NewGuid(), DomainId = domain.Id, SamAccountName = "local-user", DistinguishedName = "CN=local-user" },
        new UserAccount { ObjectGuid = Guid.NewGuid(), DomainId = otherDomain.Id, SamAccountName = "other-user", DistinguishedName = "CN=other-user" });
    await database.SaveChangesAsync();
    var visibleUsers = await inventory.GetUsersAsync();
    Assert(visibleUsers.Count == 1 && visibleUsers[0].SamAccountName == "local-user",
        "Inventory must exclude records from other domains.");
    const string staff = "OU=Staff,DC=example,DC=test";
    database.Users.AddRange(
        new UserAccount { ObjectGuid = Guid.NewGuid(), DomainId = domain.Id, SamAccountName = "alice",
            DistinguishedName = "CN=Alice," + staff, ParentContainerDn = staff, ParentContainerHash = DirectoryContainer.Hash(staff),
            Country = "NZ", Office = "Auckland", Enabled = true, LastLogonAtUtc = DateTimeOffset.UtcNow.AddDays(-60) },
        new UserAccount { ObjectGuid = Guid.NewGuid(), DomainId = domain.Id, SamAccountName = "bob",
            DistinguishedName = "CN=Bob," + staff, ParentContainerDn = staff, ParentContainerHash = DirectoryContainer.Hash(staff),
            Country = "NZ", Office = "Auckland", Enabled = false });
    await database.SaveChangesAsync();
    var explorer = new InventoryExplorerService(scope.ServiceProvider, new DatabaseConfigurationStatus(true), reportDomainConfig, inventory);
    var allFilters = new InventoryFilters("", "All", "", "", null);
    var staffSummaries = await explorer.BucketsAsync("Users", "Container", allFilters, 0);
    Assert(staffSummaries.Items.Any(b => b.Name == staff && b.Count == 2 && b.Enabled == 1 && b.Disabled == 1),
        "OU summaries must count enabled and disabled users.");
    database.Groups.Add(new SecurityGroup { ObjectGuid = Guid.NewGuid(), DomainId = domain.Id,
        SamAccountName = "staff-group", DistinguishedName = "CN=Staff Group," + staff,
        ParentContainerDn = staff, ParentContainerHash = DirectoryContainer.Hash(staff) });
    await database.SaveChangesAsync();
    var groupSummaries = await explorer.BucketsAsync("Groups", "Container", allFilters, 0);
    Assert(groupSummaries.Items.Any(b => b.Name == staff && b.Count == 1),
        "Group OU summaries must load and count groups.");
    Assert((await explorer.RowsAsync("Groups", "Container", staff, allFilters, 0)).Items.Single().Account == "staff-group",
        "Group OU summaries must drill down to matching groups.");
    var filteredUsers = await explorer.RowsAsync("Users", "Office", "Auckland",
        new InventoryFilters("", "Disabled", "NZ", "", DateTimeOffset.UtcNow.AddDays(-30)), 0);
    Assert(filteredUsers.Total == 1 && filteredUsers.Items.Single().Account == "bob",
        "Office, country, status and last logon filters must work together.");
    var containerUsers = await explorer.RowsAsync("Users", "Container", staff, allFilters, 0);
    Assert(containerUsers.Total == 2, "Container drill-down must match its summary.");
    var recordExecutor = new RecordStreamExecutor
    {
        Items = Enumerable.Range(0, 120).Select(i => new DiscoveryItem($"CN=member-{i}", "Direct group membership",
            "Domain Admins", "CN=Admins,DC=example,DC=test")).ToList()
    };
    var recordWorker = new DiscoveryBackgroundService(scope.ServiceProvider.GetRequiredService<IServiceScopeFactory>(),
        recordExecutor, Microsoft.Extensions.Logging.Abstractions.NullLogger<DiscoveryBackgroundService>.Instance);
    var collectRecords = typeof(DiscoveryBackgroundService).GetMethod("CollectLargeModuleAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
    async Task<bool> CollectRecords(PowerShellDiscoveryCommand module) => await (Task<bool>)collectRecords.Invoke(recordWorker,
        [database, scope.ServiceProvider.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>(),
            domain.Id, domain.DnsRoot, module, CancellationToken.None])!;
    Assert(await CollectRecords(PowerShellDiscoveryCommand.Relationships), "The membership stream must succeed.");
    var memberPage = await explorer.MembershipsAsync("CN=Admins,DC=example,DC=test", true, 1);
    Assert(memberPage.Total == 120 && memberPage.Items.Count == 20, "Membership drill-down must page at the database.");
    recordExecutor.Items = Enumerable.Range(0, 501).Select(i => new DiscoveryItem($"CN=failed-{i}", "Direct group membership",
        "Domain Admins", "CN=Admins,DC=example,DC=test")).ToList();
    recordExecutor.Fail = true;
    Assert(!await CollectRecords(PowerShellDiscoveryCommand.Relationships), "A failed membership stream must be reported.");
    var staleMembers = await inventory.GetModulePageAsync(PowerShellDiscoveryCommand.Relationships, "", 0);
    Assert(staleMembers?.Total == 120 && staleMembers.Error is not null,
        "A failed stream must retain the previous complete generation.");
    recordExecutor.Fail = false;
    recordExecutor.Items = [new DiscoveryItem("CN=new", "Direct group membership", "Domain Admins", "CN=Admins,DC=example,DC=test")];
    Assert(await CollectRecords(PowerShellDiscoveryCommand.Relationships), "A later membership stream must recover.");
    var newMembers = await explorer.MembershipsAsync("CN=Admins,DC=example,DC=test", true, 0);
    Assert(newMembers.Total == 1 && newMembers.Items.Single().Name == "CN=new",
        "The completed generation must replace the prior membership snapshot.");
    Assert(!await database.DiscoveryRecords.AnyAsync(r => r.Name.StartsWith("CN=failed-")),
        "A later successful scan must clean up abandoned staging generations.");
    Assert(await database.EmailDeliveries.CountAsync(d => d.Subject.Contains("sensitive group")) == 2,
        "Changed watched memberships must queue one alert when the generation commits.");
    recordExecutor.Items = [new DiscoveryItem("HOST/bpa", "msDS-GroupManagedServiceAccount", "bpa$",
        "CN=bpa,CN=Managed Service Accounts,DC=example,DC=test")];
    Assert(await CollectRecords(PowerShellDiscoveryCommand.ServicePrincipalNames), "The service account stream must succeed.");
    recordExecutor.Items =
    [
        new DiscoveryItem("CN=Nested,DC=example,DC=test", "Direct group membership", "Domain Admins", "CN=Admins,DC=example,DC=test"),
        new DiscoveryItem("CN=Alice," + staff, "Direct group membership", "Nested", "CN=Nested,DC=example,DC=test"),
        new DiscoveryItem("CN=Unknown,DC=example,DC=test", "Direct group membership", "Nested", "CN=Nested,DC=example,DC=test"),
        new DiscoveryItem("CN=Admins,DC=example,DC=test", "Direct group membership", "Nested", "CN=Nested,DC=example,DC=test"),
        new DiscoveryItem("CN=bpa,CN=Managed Service Accounts,DC=example,DC=test", "Direct group membership", "Domain Admins", "CN=Admins,DC=example,DC=test"),
        new DiscoveryItem("CN=other,CN=Managed Service Accounts,DC=example,DC=test", "Direct group membership", "Domain Admins", "CN=Admins,DC=example,DC=test")
    ];
    Assert(await CollectRecords(PowerShellDiscoveryCommand.Relationships), "The recursive membership stream must succeed.");
    var privileged = await new PrivilegedAccountsService(scope.ServiceProvider, new DatabaseConfigurationStatus(true), reportDomainConfig).GetAsync();
    var admins = privileged.Groups.Single(g => g.Name == "Domain Admins");
    Assert(admins.Members.Count == 5 && admins.Members.Any(m => m.Kind == "Group" && m.DistinguishedName.StartsWith("CN=Nested")) &&
        admins.Members.Any(m => m.Kind == "User" && m.DistinguishedName.StartsWith("CN=Alice")) &&
        admins.Members.Any(m => m.Kind == "Unresolved" && m.DistinguishedName.StartsWith("CN=Unknown")) &&
        admins.Members.Any(m => m.Kind == "gMSA" && m.DistinguishedName.StartsWith("CN=bpa,")) &&
        admins.Members.Any(m => m.Kind == "Managed service account (inferred)" && m.DistinguishedName.StartsWith("CN=other,")) &&
        privileged.Groups.Single(g => g.Name == "Schema Admins").Warning is not null,
        "Privileged accounts must traverse nested groups once, handle cycles and report unavailable roots.");
    recordExecutor.Items = Enumerable.Range(0, 110).Select(i => new DiscoveryItem($"HTTP/service-{i}", "user", "svc",
        "CN=svc,DC=example,DC=test")).ToList();
    Assert(await CollectRecords(PowerShellDiscoveryCommand.ServicePrincipalNames), "The SPN stream must succeed.");
    var spns = await inventory.GetModulePageAsync(PowerShellDiscoveryCommand.ServicePrincipalNames, "service-", 5);
    Assert(spns?.Total == 110 && spns.Items.Count == 10, "SPN filtering and paging must run against the completed generation.");
    var streamingExecutor = new StreamingTestExecutor { Count = 1001 };
    var streamingWorker = new DiscoveryBackgroundService(scope.ServiceProvider.GetRequiredService<IServiceScopeFactory>(),
        streamingExecutor, Microsoft.Extensions.Logging.Abstractions.NullLogger<DiscoveryBackgroundService>.Instance);
    var snapshotType = typeof(DiscoveryBackgroundService).GetNestedType("UserSnapshot", BindingFlags.NonPublic)!;
    var saveType = typeof(Func<,,,,>).MakeGenericType(typeof(WindgrassBPADbContext), typeof(Guid),
        typeof(IReadOnlyList<>).MakeGenericType(snapshotType), typeof(CancellationToken), typeof(Task));
    var saveUsers = typeof(DiscoveryBackgroundService).GetMethod("UpsertUsersAsync", BindingFlags.Static | BindingFlags.NonPublic)!
        .CreateDelegate(saveType);
    var collectItems = typeof(DiscoveryBackgroundService).GetMethod("CollectItemsAsync", BindingFlags.Instance | BindingFlags.NonPublic)!
        .MakeGenericMethod(snapshotType);
    async Task<int> CollectUsers() => await (Task<int>)collectItems.Invoke(streamingWorker,
        [PowerShellDiscoveryCommand.Users, domain.DnsRoot, domain.Id,
            scope.ServiceProvider.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>(), saveUsers, CancellationToken.None])!;
    Assert(await CollectUsers() == 1001 && streamingExecutor.Characters > 8 * 1024 * 1024 &&
        await database.Users.CountAsync(u => u.SamAccountName.StartsWith("stream-test-")) == 1001,
        "Streaming discovery must persist multiple batches exceeding the old aggregate output limit.");
    await database.Users.Where(u => u.SamAccountName.StartsWith("stream-test-")).ExecuteDeleteAsync();
    streamingExecutor.Count = 0;
    Assert(await CollectUsers() == 0, "Empty streams must complete without records.");
    database.DiscoveryModuleSnapshots.Add(new DiscoveryModuleSnapshot
    {
        DomainId = domain.Id, Module = nameof(PowerShellDiscoveryCommand.LockedUsers),
        LastAttemptAtUtc = DateTimeOffset.UtcNow, Error = "Locked-user test error"
    });
    await database.SaveChangesAsync();
    var sqlUiServices = new ServiceCollection();
    sqlUiServices.AddLogging();
    sqlUiServices.AddAuthorizationCore();
    sqlUiServices.AddInfrastructure(sqlConnection);
    sqlUiServices.AddSingleton<NavigationManager>(new TestNavigationManager());
    sqlUiServices.AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(
        new Dictionary<string, string?> { ["ConnectionStrings:WindgrassBPA"] = sqlConnection }).Build());
    sqlUiServices.AddSingleton(new DomainConfiguration(() => "example.test"));
    sqlUiServices.AddSingleton<MachineDomainJoinStatus>();
    sqlUiServices.AddSingleton<DiscoveryReadiness>();
    sqlUiServices.AddScoped<DirectoryInventoryService>();
    sqlUiServices.AddScoped<InventoryExplorerService>();
    sqlUiServices.AddScoped<AiInsightService>();
    sqlUiServices.AddScoped<EventLogReportService>();
    sqlUiServices.AddScoped<ScheduleService>();
    await using (var sqlUiProvider = sqlUiServices.BuildServiceProvider())
    await using (var renderer = new HtmlRenderer(sqlUiProvider, sqlUiProvider.GetRequiredService<ILoggerFactory>()))
    {
        sqlUiProvider.GetRequiredService<NavigationManager>().NavigateTo("dns");
        var parameters = ParameterView.FromDictionary(new Dictionary<string, object?>
            { ["Module"] = PowerShellDiscoveryCommand.Dns, ["Title"] = "DNS" });
        var html = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<WindgrassBPA.Web.Components.Shared.PagedDiscoveryModule>(parameters)).ToHtmlString());
        Assert(html.Contains("AD-integrated zone", StringComparison.Ordinal), "DNS snapshot did not render.");
        Assert(html.Contains("Simulated module failure", StringComparison.Ordinal), "The latest module failure was not displayed.");
        Assert(html.Contains("previous successful snapshot", StringComparison.Ordinal), "Stale snapshot warning was not displayed.");
        var eventHtml = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<EventLogs>()).ToHtmlString());
        Assert(eventHtml.Contains("dc1.example.test", StringComparison.Ordinal) &&
            eventHtml.Contains("Account lockouts", StringComparison.Ordinal) &&
            eventHtml.Contains("TESTDOMAIN\\dan", StringComparison.Ordinal) &&
            !eventHtml.Contains(eventTestPassword, StringComparison.Ordinal),
            "The event report page must show discovered controllers and templates without exposing passwords.");
        var lockedHtml = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<LockedUsers>()).ToHtmlString());
        Assert(lockedHtml.Contains("Locked-user test error", StringComparison.Ordinal),
            "The locked-user page must show an error even when no refresh has succeeded.");
        var usersHtml = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<Users>()).ToHtmlString());
        Assert(usersHtml.Contains(staff, StringComparison.Ordinal) && usersHtml.Contains("Show details", StringComparison.Ordinal),
            "The users page must render container summaries and drill-down controls.");
    }
    var lockedServices = new ServiceCollection();
    lockedServices.AddLogging();
    lockedServices.AddInfrastructure(sqlConnection);
    lockedServices.AddSingleton(reportDomainConfig);
    await using (var lockedProvider = lockedServices.BuildServiceProvider())
    {
        var lockedWorker = new LockedUsersBackgroundService(lockedProvider.GetRequiredService<IServiceScopeFactory>(),
            new FakeExecutor { Json = "[{\"Name\":\"example.test\",\"Type\":\"Locked user\"},{\"Name\":\"alice\",\"Type\":\"Locked user\"}]" },
            Microsoft.Extensions.Logging.Abstractions.NullLogger<LockedUsersBackgroundService>.Instance);
        await lockedWorker.StartAsync(CancellationToken.None);
        try
        {
            DiscoveryModuleSnapshot? refreshed = null;
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < deadline)
            {
                refreshed = await database.DiscoveryModuleSnapshots.AsNoTracking().SingleAsync(s =>
                    s.DomainId == domain.Id && s.Module == nameof(PowerShellDiscoveryCommand.LockedUsers));
                if (refreshed.LastSuccessAtUtc is not null) break;
                await Task.Delay(50);
            }
            Assert(refreshed?.LastSuccessAtUtc is not null && refreshed.Error is null &&
                refreshed.DataJson!.Contains("example.test", StringComparison.Ordinal),
                "The discovery service must refresh and persist locked-user results.");
            Assert(await database.EmailDeliveries.CountAsync(d => d.LockAccount == "alice") == 1,
                "A watched newly locked account must create an email alert.");
        }
        finally { await lockedWorker.StopAsync(CancellationToken.None); lockedWorker.Dispose(); }
        var priorCheck = await database.DiscoveryModuleSnapshots.AsNoTracking().Where(s => s.DomainId == domain.Id &&
            s.Module == nameof(PowerShellDiscoveryCommand.LockedUsers)).Select(s => s.LastSuccessAtUtc).SingleAsync();
        var repeatWorker = new LockedUsersBackgroundService(lockedProvider.GetRequiredService<IServiceScopeFactory>(),
            new FakeExecutor { Json = "[{\"Name\":\"example.test\",\"Type\":\"Locked user\"},{\"Name\":\"alice\",\"Type\":\"Locked user\"}]" },
            Microsoft.Extensions.Logging.Abstractions.NullLogger<LockedUsersBackgroundService>.Instance);
        await repeatWorker.StartAsync(CancellationToken.None);
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(10);
            var repeated = false;
            while (DateTime.UtcNow < deadline)
            {
                var check = await database.DiscoveryModuleSnapshots.AsNoTracking().Where(s => s.DomainId == domain.Id &&
                    s.Module == nameof(PowerShellDiscoveryCommand.LockedUsers)).Select(s => s.LastSuccessAtUtc).SingleAsync();
                if (check > priorCheck) { repeated = true; break; }
                await Task.Delay(50);
            }
            Assert(repeated && await database.EmailDeliveries.CountAsync(d => d.LockAccount == "alice") == 1,
                "A still-locked account must not trigger repeated alerts.");
        }
        finally { await repeatWorker.StopAsync(CancellationToken.None); repeatWorker.Dispose(); }

        var sourceRefresh = new LockSourceTestExecutor
        {
            LockedJson = "[{\"Name\":\"alice\",\"Type\":\"Locked user\",\"Related\":\"CN=alice\"}]"
        };
        async Task<List<DiscoveryItem>> RefreshLocked()
        {
            var oldCheck = await database.DiscoveryModuleSnapshots.AsNoTracking().Where(s => s.DomainId == domain.Id &&
                s.Module == nameof(PowerShellDiscoveryCommand.LockedUsers)).Select(s => s.LastSuccessAtUtc).SingleAsync();
            var worker = new LockedUsersBackgroundService(lockedProvider.GetRequiredService<IServiceScopeFactory>(),
                sourceRefresh, Microsoft.Extensions.Logging.Abstractions.NullLogger<LockedUsersBackgroundService>.Instance);
            await worker.StartAsync(CancellationToken.None);
            try
            {
                var deadline = DateTime.UtcNow.AddSeconds(10);
                while (DateTime.UtcNow < deadline)
                {
                    var state = await database.DiscoveryModuleSnapshots.AsNoTracking().SingleAsync(s => s.DomainId == domain.Id &&
                        s.Module == nameof(PowerShellDiscoveryCommand.LockedUsers));
                    if (state.LastSuccessAtUtc > oldCheck)
                        return JsonSerializer.Deserialize<List<DiscoveryItem>>(state.DataJson!)!;
                    await Task.Delay(50);
                }
                throw new Exception("Locked-user refresh did not complete.");
            }
            finally { await worker.StopAsync(CancellationToken.None); worker.Dispose(); }
        }
        var found = await RefreshLocked();
        Assert(found.Single().LockoutSource == "192.0.2.1" && found.Single().LockoutSourceAttempts == 1,
            "The locked-user snapshot must persist a found source.");
        await RefreshLocked();
        Assert(sourceRefresh.Calls == 1, "A found source must survive a worker restart without another lookup.");
        sourceRefresh.LockedJson = "[]";
        Assert((await RefreshLocked()).Count == 0, "Unlocked accounts and their sources must be discarded.");
        sourceRefresh.LockedJson = "[{\"Name\":\"alice\",\"Type\":\"Locked user\",\"Related\":\"CN=alice\"}]";
        var relocked = await RefreshLocked();
        Assert(relocked.Single().LockoutSourceAttempts == 1 && sourceRefresh.Calls == 2,
            "A relocked account must receive a fresh source search.");
    }
    var external = new ExternalSystemService(scope.ServiceProvider, new DatabaseConfigurationStatus(true));
    await external.AddAsync(" Monitoring ", "https://example.test/monitor", " Local ");
    var saved = await external.GetAsync();
    Assert(saved.Count == 1 && saved[0].Name == "Monitoring", "External system was not saved.");
    await external.DeleteAsync(saved[0].Id);
    Assert((await external.GetAsync()).Count == 0, "External system was not removed.");
    var aiProfiles = new AiAssistantProfileService(scope.ServiceProvider, new DatabaseConfigurationStatus(true));
    const string testKey = "test-key-not-a-real-credential";
    await aiProfiles.SaveAsync(null, "Remote test", "Remote", "OpenAI", "https://example.test/v1/", "test-model", testKey, false);
    var remote = (await aiProfiles.GetAsync()).Single();
    await ThrowsAsync<ArgumentException>(() => aiProfiles.SetInsightProfileAsync(remote.Id));
    var stored = await database.AiAssistantProfiles.AsNoTracking().SingleAsync();
    Assert(remote.HasApiKey && stored.ProtectedApiKey is not null && !stored.ProtectedApiKey.Contains(testKey, StringComparison.Ordinal),
        "API keys must be protected rather than stored as plaintext.");
    var aiHandler = new ProviderHandler();
    var remoteClient = new AiAssistantClient(new HttpClient(aiHandler), aiProfiles);
    await ThrowsAsync<ArgumentException>(() => remoteClient.AskAsync(remote, "Test question", false));
    Assert(aiHandler.Calls == 0, "Remote requests require explicit confirmation.");
    Assert(await remoteClient.AskAsync(remote, "Test question", true) == "OpenAI answer", "OpenAI response was not returned.");
    Assert(aiHandler.Address == new Uri("https://example.test/v1/chat/completions") &&
        aiHandler.Authorization == $"Bearer {testKey}", "OpenAI endpoint or authentication is incorrect.");
    using (var json = JsonDocument.Parse(aiHandler.Body!))
    {
        Assert(json.RootElement.GetProperty("model").GetString() == "test-model" &&
            json.RootElement.GetProperty("messages")[1].GetProperty("content").GetString() == "Test question" &&
            !json.RootElement.TryGetProperty("evidence", out _), "The OpenAI request contained unexpected data.");
    }
    aiHandler.Status = HttpStatusCode.Unauthorized;
    aiHandler.Response = "{\"error\":\"provider secret text\"}";
    try { await remoteClient.AskAsync(remote, "Test question", true); throw new Exception("Expected provider error."); }
    catch (InvalidOperationException ex)
    {
        Assert(ex.Message.Contains("401", StringComparison.Ordinal) && !ex.Message.Contains("provider secret text", StringComparison.Ordinal),
            "Provider error bodies must not be exposed.");
    }
    aiHandler.Status = HttpStatusCode.OK;
    await ThrowsAsync<ArgumentException>(() => aiProfiles.SaveAsync(remote.Id, remote.Name, "Remote", "OpenAI",
        "https://other.example.test/v1/", remote.Model, null, false));
    await aiProfiles.SaveAsync(remote.Id, remote.Name, "Remote", "Anthropic", "https://example.test/v1/", "claude-test", testKey, false);
    await ThrowsAsync<InvalidOperationException>(() => remoteClient.AskAsync(remote, "Test question", true));
    Assert(aiHandler.Calls == 2, "A changed profile must be reviewed before sending.");
    remote = (await aiProfiles.GetAsync()).Single();
    aiHandler.Response = "{\"content\":[{\"type\":\"text\",\"text\":\"Claude answer\"}]}";
    Assert(await remoteClient.AskAsync(remote, "Test question", true) == "Claude answer", "Claude response was not returned.");
    Assert(aiHandler.Address == new Uri("https://example.test/v1/messages") &&
        aiHandler.ApiKey == testKey && aiHandler.Version == "2023-06-01" && aiHandler.Authorization is null,
        "Anthropic endpoint or authentication is incorrect.");
    await aiProfiles.SaveAsync(remote.Id, "Local test", "Local", "Ollama", "http://127.0.0.1:11434/", "llama3.2", null, true);
    var local = (await aiProfiles.GetAsync()).Single();
    Assert(!local.HasApiKey, "Clearing an API key failed.");
    aiHandler.Response = "{\"message\":{\"role\":\"assistant\",\"content\":\"Ollama answer\"},\"done\":true}";
    Assert(await remoteClient.AskAsync(local, "Test question", false) == "Ollama answer", "Ollama response was not returned.");
    Assert(aiHandler.Address == new Uri("http://127.0.0.1:11434/api/chat") && aiHandler.Authorization is null,
        "The local Ollama request used unexpected endpoint or credentials.");
    await aiProfiles.SaveAsync(local.Id, local.Name, "Local", "Ollama", "https://gpu.example.test:11434/", local.Model, null, false);
    local = (await aiProfiles.GetAsync()).Single();
    Assert(await remoteClient.AskAsync(local, "Test connection", false) == "Ollama answer" &&
        aiHandler.Address == new Uri("https://gpu.example.test:11434/api/chat"),
        "A saved HTTPS hostname must support local model connection testing.");
    await aiProfiles.SaveAsync(local.Id, local.Name, "Local", "Ollama", "http://192.168.3.22:11434/", local.Model, null, false);
    local = (await aiProfiles.GetAsync()).Single();
    Assert(await remoteClient.AskAsync(local, "Test connection", false) == "Ollama answer" &&
        aiHandler.Address == new Uri("http://192.168.3.22:11434/api/chat"),
        "A saved LAN model must support connection testing.");
    aiHandler.Response = "{\"models\":[{\"name\":\"llama3.2:latest\"}]}";
    await remoteClient.CheckLocalConnectionAsync(local);
    Assert(aiHandler.Address == new Uri("http://192.168.3.22:11434/api/tags") && aiHandler.Method == HttpMethod.Get,
        "The dashboard must check the Ollama model list without running inference.");
    aiHandler.Response = "{\"models\":[]}";
    await ThrowsAsync<InvalidOperationException>(() => remoteClient.CheckLocalConnectionAsync(local));
    aiHandler.Status = HttpStatusCode.ServiceUnavailable;
    await ThrowsAsync<InvalidOperationException>(() => remoteClient.CheckLocalConnectionAsync(local));
    aiHandler.Status = HttpStatusCode.OK;
    aiHandler.Response = "{\"message\":{\"role\":\"assistant\",\"content\":\"Ollama answer\"},\"done\":true}";
    await ThrowsAsync<ArgumentException>(() => remoteClient.AskLocalAsync(
        remote with { Location = "Remote" }, "Test question"));
    var completedScan = new ScanHistory
    {
        DomainId = domain.Id, Module = "ReadOnly", Status = ScanStatus.Completed, CompletedAtUtc = DateTimeOffset.UtcNow
    };
    database.ScanHistory.Add(completedScan);
    await database.SaveChangesAsync();
    await aiProfiles.SetInsightProfileAsync(local.Id);
    var dashboardServices = new ServiceCollection();
    dashboardServices.AddLogging();
    dashboardServices.AddAuthorizationCore(options => options.AddPolicy("ConfigureWindgrassBPA", policy => policy.RequireRole("admin")));
    dashboardServices.AddInfrastructure(sqlConnection);
    dashboardServices.AddSingleton(new DatabaseConfigurationStatus(true));
    dashboardServices.AddSingleton(new DomainConfiguration(() => "example.test"));
    dashboardServices.AddSingleton<MachineDomainJoinStatus>();
    dashboardServices.AddScoped<DirectoryInventoryService>();
    dashboardServices.AddScoped<ScheduleService>();
    dashboardServices.AddScoped<AiAssistantProfileService>();
    dashboardServices.AddScoped<AiInsightService>();
    dashboardServices.AddScoped(_ => remoteClient);
    dashboardServices.AddSingleton<AiConnectionMonitor>();
    await using (var dashboardProvider = dashboardServices.BuildServiceProvider())
    await using (var dashboardRenderer = new HtmlRenderer(dashboardProvider, dashboardProvider.GetRequiredService<ILoggerFactory>()))
    {
        async Task<string> RenderDashboard() => await dashboardRenderer.Dispatcher.InvokeAsync(async () =>
            (await dashboardRenderer.RenderComponentAsync<Home>()).ToHtmlString());
        aiHandler.Response = "{\"models\":[{\"name\":\"llama3.2:latest\"}]}";
        var connected = await RenderDashboard();
        Assert(connected.Contains("Connected", StringComparison.Ordinal) && !connected.Contains("Checking connection", StringComparison.Ordinal),
            "The rendered dashboard must transition to Connected.");
        aiHandler.Response = "{\"models\":[]}";
        var staleCache = await RenderDashboard();
        Assert(staleCache.Contains("Connected", StringComparison.Ordinal), "The dashboard shows the monitor's latest result.");
        await dashboardProvider.GetRequiredService<AiConnectionMonitor>().CheckLocalAsync(
            (await aiProfiles.GetAsync()).Single(p => p.Id == local.Id));
        var disconnected = await RenderDashboard();
        Assert(disconnected.Contains("Not connected", StringComparison.Ordinal) && !disconnected.Contains("Checking connection", StringComparison.Ordinal),
            "The rendered dashboard must transition to Not connected.");
    }
    aiHandler.Response = "{\"message\":{\"role\":\"assistant\",\"content\":\"Ollama answer\"},\"done\":true}";
    await eventReports.QueueAsync(savedReport.Id);
    var aiRun = await database.EventLogRuns.OrderByDescending(r => r.QueuedAtUtc).FirstAsync();
    var aiEventServices = new ServiceCollection();
    aiEventServices.AddLogging();
    aiEventServices.AddInfrastructure(sqlConnection);
    aiEventServices.AddSingleton(reportDomainConfig);
    aiEventServices.AddScoped<EventLogReportService>();
    aiEventServices.AddScoped(_ => remoteClient);
    aiEventServices.AddScoped<AiInsightProcessor>();
    await using (var aiEventProvider = aiEventServices.BuildServiceProvider())
    await using (var aiEventScope = aiEventProvider.CreateAsyncScope())
    {
        var eventWorker = new EventLogBackgroundService(aiEventProvider.GetRequiredService<IServiceScopeFactory>(), new FakeEventCollector(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<EventLogBackgroundService>.Instance);
        var processReport = typeof(EventLogBackgroundService).GetMethod("ProcessAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await (Task)processReport.Invoke(eventWorker, [aiEventScope.ServiceProvider, database, aiRun, CancellationToken.None])!;
    }
    Assert(aiRun.Status == "Completed" && aiRun.AiInsight == "Ollama answer" &&
        aiHandler.Address == new Uri("http://192.168.3.22:11434/api/chat") &&
        aiHandler.Body!.Contains("event-end-marker", StringComparison.Ordinal),
        "Completed event reports must be analyzed by the configured local model.");
    await ThrowsAsync<ArgumentException>(() => aiProfiles.SaveAsync(local.Id, local.Name, "Local", "Ollama",
        local.BaseAddress, local.Model, testKey, false));
    var config = new ConfigurationBuilder().AddInMemoryCollection(
        new Dictionary<string, string?> { ["ConnectionStrings:WindgrassBPA"] = sqlConnection }).Build();
    var domainConfig = new DomainConfiguration(() => "example.test");
    var processor = new AiInsightProcessor(database, domainConfig, remoteClient, new ComplianceService(scope.ServiceProvider.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>(), domainConfig),
        Microsoft.Extensions.Logging.Abstractions.NullLogger<AiInsightProcessor>.Instance);
    var relationshipGeneration = await database.DiscoveryModuleSnapshots.Where(s => s.DomainId == domain.Id && s.Module == "Relationships")
        .Select(s => s.Generation).SingleAsync();
    var disabledMembership = new DiscoveryRecord { DomainId = domain.Id, Module = "Relationships", Generation = relationshipGeneration!.Value,
        Name = "CN=Bob," + staff, Type = "Direct group membership", Detail = "staff-group", Related = "CN=Staff Group," + staff };
    database.DiscoveryRecords.Add(disabledMembership);
    await database.SaveChangesAsync();
    var sectionData = typeof(AiInsightProcessor).GetMethod("BuildSectionDataAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
    var groupData = await (Task<string>)sectionData.Invoke(processor, [domain.Id, "Groups", CancellationToken.None])!;
    Assert(groupData.Contains("\"bob\"", StringComparison.OrdinalIgnoreCase) && groupData.Contains("staff-group", StringComparison.Ordinal),
        "Group insight evidence must include disabled users' current direct memberships.");
    var gpoSnapshot = await database.DiscoveryModuleSnapshots.FindAsync(domain.Id, "GroupPolicy");
    var addedGpoSnapshot = gpoSnapshot is null;
    if (addedGpoSnapshot)
    {
        gpoSnapshot = new DiscoveryModuleSnapshot { DomainId = domain.Id, Module = "GroupPolicy" };
        database.DiscoveryModuleSnapshots.Add(gpoSnapshot);
    }
    var originalGpoGeneration = gpoSnapshot!.Generation;
    gpoSnapshot.Generation = Guid.NewGuid();
    await database.SaveChangesAsync();
    var gpoData = await (Task<string>)sectionData.Invoke(processor, [domain.Id, "GroupPolicy", CancellationToken.None])!;
    Assert(!gpoData.Contains("\"DataJson\":null", StringComparison.OrdinalIgnoreCase) &&
        gpoData.Contains("streamed records", StringComparison.OrdinalIgnoreCase) &&
        gpoData.Contains("GroupPolicyAnalysis", StringComparison.Ordinal),
        "GPO insight evidence must explain streamed inventory and separate partial policy analysis, not misrepresent null snapshot JSON.");
    if (addedGpoSnapshot) database.DiscoveryModuleSnapshots.Remove(gpoSnapshot);
    else gpoSnapshot.Generation = originalGpoGeneration;
    await database.SaveChangesAsync();
    database.DiscoveryRecords.Remove(disabledMembership);
    await database.SaveChangesAsync();
    var before = aiHandler.Calls;
    await database.Database.OpenConnectionAsync();
    try
    {
        await database.Database.ExecuteSqlRawAsync("""
            CREATE USER [WindgrassBPA_TestWorker] WITHOUT LOGIN;
            GRANT SELECT ON dbo.ApplicationSettings TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.Domains TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.ScanHistory TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.Users TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.Computers TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.Groups TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.Findings TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.FindingEvidence TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.GroupMembership TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.DomainControllers TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.OrganizationalUnits TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.EventLogRuns TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.EventLogReports TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.DiscoveryModuleSnapshots TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.DiscoveryRecords TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.TaskSchedules TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.AiInsightConfigurations TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.AiAssistantProfiles (Id, Name, Location, Provider, BaseAddress, Model, Revision) TO [WindgrassBPA_TestWorker];
            GRANT SELECT, INSERT, UPDATE ON dbo.AiDiscoveryInsights TO [WindgrassBPA_TestWorker];
            GRANT SELECT, INSERT, UPDATE ON dbo.AiInsightActivities TO [WindgrassBPA_TestWorker];
            GRANT SELECT, INSERT, UPDATE ON dbo.AiFindings TO [WindgrassBPA_TestWorker];
            GRANT SELECT ON dbo.ScanSettings TO [WindgrassBPA_TestWorker];
            EXECUTE AS USER = 'WindgrassBPA_TestWorker';
            """);
        aiHandler.AutoFindings = true;
        var standardSections = AiInsightProcessor.Sections.Where(s => !AiInsightProcessor.ExtendedSections.Contains(s)).ToArray();
        foreach (var section in standardSections)
            Assert(await processor.ProcessNextAsync(), $"Expected automatic processing for {section}.");
        Assert(!await processor.ProcessNextAsync() && aiHandler.Calls == before + standardSections.Length,
            "A completed scan must be processed once per section.");
        Assert(!aiHandler.Body!.Contains("event-end-marker", StringComparison.Ordinal) &&
            !aiHandler.Body.Contains("alice", StringComparison.Ordinal) &&
            !aiHandler.Body.Contains(eventTestPassword, StringComparison.Ordinal),
            "Dashboard must not receive raw inventory, event data or stored passwords.");
        using (var finalRequest = JsonDocument.Parse(aiHandler.Body))
        {
            var prompt = finalRequest.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
            Assert(prompt.Contains("Dashboard assessment", StringComparison.Ordinal) && prompt.Contains("Ollama answer", StringComparison.Ordinal) &&
                prompt.Contains("Findings summary", StringComparison.Ordinal),
                "Dashboard must run last and receive the current findings and other section responses.");
        }
        await ThrowsAsync<Microsoft.Data.SqlClient.SqlException>(() =>
            database.Database.ExecuteSqlRawAsync("SELECT ProtectedApiKey FROM dbo.AiAssistantProfiles"));
        await database.Database.ExecuteSqlRawAsync("REVERT");
    }
    finally { await database.Database.CloseConnectionAsync(); }
    var results = await database.AiDiscoveryInsights.AsNoTracking().ToListAsync();
    Assert(results.Count == AiInsightProcessor.Sections.Length - AiInsightProcessor.ExtendedSections.Length && results.All(i => i.ScanId == completedScan.Id &&
        i.Text == (i.Section == "Findings" ? "Findings summary" : "Ollama answer")),
        "Automatic insights were not stored for each discovery page.");
    var testedUser = await database.Users.SingleAsync(i => i.SamAccountName == "alice");
    testedUser.LastSeenAtUtc = completedScan.StartedAtUtc;
    await database.SaveChangesAsync();
    string Assessment(bool reported) => JsonSerializer.Serialize(new
    {
        summary = "Assessment",
        findings = reported
            ? new[] { new { key = "Inactive Alice", title = "Inactive account", description = "Review account",
                severity = "Medium", evidence = "Alice was observed enabled", source = "users" } }
            : []
    });
    var usersOnly = new HashSet<string> { "Users" };
    var noSections = new HashSet<string>();
    var reply = "<think>{ \"findings\": 1 }</think>\n```json\n" + Assessment(true) + "\n```";
    await AiFindingAssessment.ApplyAsync(database, completedScan, reply, usersOnly, CancellationToken.None);
    await database.SaveChangesAsync();
    var trackedFinding = await database.AiFindings.SingleAsync();
    Assert(trackedFinding.Status == FindingStatus.Open && (await inventory.GetSummaryAsync()).OpenFindings == 1,
        "A new AI finding must be stored and counted on the dashboard.");
    var criticalFinding = new Finding { DomainId = domain.Id, Category = "Test", Title = "Critical priority",
        Description = "Test", SourceModule = "Test", Severity = FindingSeverity.Critical };
    database.Findings.Add(criticalFinding);
    await database.SaveChangesAsync();
    var findingUi = new ServiceCollection();
    findingUi.AddLogging();
    findingUi.AddAuthorizationCore(options => options.AddPolicy("ConfigureWindgrassBPA", policy => policy.RequireRole("admin")));
    findingUi.AddInfrastructure(sqlConnection);
    findingUi.AddSingleton(new DatabaseConfigurationStatus(true));
    findingUi.AddSingleton(domainConfig);
    findingUi.AddScoped<DirectoryInventoryService>();
    findingUi.AddScoped<AiInsightService>();
    findingUi.AddScoped<PrivilegedAccountsService>();
    await using (var findingProvider = findingUi.BuildServiceProvider())
    await using (var findingRenderer = new HtmlRenderer(findingProvider, findingProvider.GetRequiredService<ILoggerFactory>()))
    {
        async Task<string> RenderFindings(bool admin)
        {
            var claims = admin ? new[] { new Claim(ClaimTypes.Role, "admin") } : Array.Empty<Claim>();
            var parameters = ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                ["Value"] = Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity(claims, "test")))),
                ["ChildContent"] = (RenderFragment)(builder => { builder.OpenComponent<Findings>(0); builder.CloseComponent(); })
            });
            return await findingRenderer.Dispatcher.InvokeAsync(async () =>
                (await findingRenderer.RenderComponentAsync<CascadingValue<Task<AuthenticationState>>>(parameters)).ToHtmlString());
        }
        var administratorFindings = await RenderFindings(true);
        var privilegedHtml = await findingRenderer.Dispatcher.InvokeAsync(async () =>
            (await findingRenderer.RenderComponentAsync<PrivilegedAccounts>()).ToHtmlString());
        Assert(privilegedHtml.Contains("Domain Admins", StringComparison.Ordinal) &&
            privilegedHtml.Contains("Schema Admins", StringComparison.Ordinal) &&
            privilegedHtml.Contains("Enterprise Admins", StringComparison.Ordinal),
            "The privileged accounts page must show each requested administrative group.");
        Assert(administratorFindings.Contains("Inactive account", StringComparison.Ordinal),
            "Administrators must see AI finding details.");
        Assert(administratorFindings.IndexOf("Critical priority", StringComparison.Ordinal) <
            administratorFindings.IndexOf("Inactive account", StringComparison.Ordinal),
            "Open findings from both sources must be ordered by severity.");
        Assert(!(await RenderFindings(false)).Contains("Inactive account", StringComparison.Ordinal),
            "AI finding details must not be shown to other users.");
    }
    database.Findings.Remove(criticalFinding);
    await database.SaveChangesAsync();
    var invalid = await ThrowsAsync<InvalidOperationException>(() => AiFindingAssessment.ApplyAsync(database, completedScan,
        "Sorry, I cannot do that.", usersOnly, CancellationToken.None));
    Assert(invalid.Message.Contains("Sorry", StringComparison.Ordinal), "An unusable reply must be reported with its start.");
    Assert(trackedFinding.Status == FindingStatus.Open, "A failed assessment must not resolve findings.");
    var malformed = await ThrowsAsync<InvalidOperationException>(() => AiFindingAssessment.ApplyAsync(database, completedScan,
        "{\"summary\":\"Open Findings\",\"findings\":[{\"evidence\":\"x\", source\":\"bad\"}]}", usersOnly, CancellationToken.None));
    Assert(malformed.Message.Contains("malformed", StringComparison.OrdinalIgnoreCase) && trackedFinding.Status == FindingStatus.Open,
        "Malformed findings JSON must report the error without resolving existing findings.");
    await AiFindingAssessment.ApplyAsync(database, completedScan, Assessment(false), noSections, CancellationToken.None);
    await database.SaveChangesAsync();
    Assert(trackedFinding.Status == FindingStatus.Open && trackedFinding.AssessmentNote is not null,
        "A finding must stay open when its section insight is unavailable.");
    await AiFindingAssessment.ApplyAsync(database, completedScan, Assessment(false), usersOnly, CancellationToken.None);
    await database.SaveChangesAsync();
    Assert(trackedFinding.Status == FindingStatus.Resolved && (await inventory.GetSummaryAsync()).OpenFindings == 0,
        "A finding the section insight no longer reports must be resolved and leave the dashboard count.");
    await AiFindingAssessment.ApplyAsync(database, completedScan, Assessment(true), usersOnly, CancellationToken.None);
    await database.SaveChangesAsync();
    Assert(trackedFinding.Status == FindingStatus.Open && await database.AiFindings.CountAsync() == 1,
        "A recurring issue must reopen its prior finding rather than add a duplicate.");
    await database.AiFindings.Where(i => i.Id == trackedFinding.Id).ExecuteDeleteAsync();
    database.Entry(trackedFinding).State = EntityState.Detached;
    var insights = new AiInsightService(scope.ServiceProvider, new DatabaseConfigurationStatus(true), domainConfig);
    Assert((await insights.GetAsync("Dns")).Insight?.Text == "Ollama answer", "The page insight was not returned.");
    var failedInsight = await database.AiDiscoveryInsights.SingleAsync(i => i.Section == "Dns");
    failedInsight.Error = "Temporary model failure";
    failedInsight.Text = null;
    failedInsight.GeneratedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-6);
    await database.SaveChangesAsync();
    Assert(await processor.ProcessNextAsync() && failedInsight.Error is null && failedInsight.Text == "Ollama answer",
        "Failed insights must be retried automatically.");
    using (var request = JsonDocument.Parse(aiHandler.Body!))
    {
        var prompt = request.RootElement.GetProperty("messages")[1].GetProperty("content").GetString()!;
        Assert(prompt.Contains("DNS records", StringComparison.Ordinal) &&
            prompt.Contains("Findings, Suggested checks, and Investigation guide", StringComparison.Ordinal) &&
            !prompt.Contains("event-end-marker", StringComparison.Ordinal),
            "Page analysis must request relevant guidance and exclude other sections' data.");
    }
    Assert((await insights.GetAsync("Findings")).Status.Contains("earlier", StringComparison.Ordinal) &&
        (await insights.GetAsync("Dashboard")).Status.Contains("earlier", StringComparison.Ordinal),
        "A recovered section must invalidate its dependent summaries.");
    Assert(await processor.ProcessNextAsync() && (await insights.GetAsync("Findings")).Insight?.Text == "Findings summary",
        "Findings must refresh after a recovered section.");
    Assert(await processor.ProcessNextAsync() && (await insights.GetAsync("Dashboard")).Status.StartsWith("Generated", StringComparison.Ordinal),
        "Dashboard must refresh after Findings.");
    await aiProfiles.SetInsightProfileAsync(local.Id);
    var blockingHandler = new BlockingAiHandler();
    var blockingProcessor = new AiInsightProcessor(database, domainConfig,
        new AiAssistantClient(new HttpClient(blockingHandler), aiProfiles), null!,
        Microsoft.Extensions.Logging.Abstractions.NullLogger<AiInsightProcessor>.Instance);
    var processing = blockingProcessor.ProcessNextAsync();
    await blockingHandler.Entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
    var activityService = new AiActivityService(scope.ServiceProvider, new DatabaseConfigurationStatus(true), domainConfig);
    try
    {
        var running = await activityService.GetAsync();
        Assert(running.Activity is { Status: "Waiting", Section: "Users", HasPrompt: true, HasResponse: false } &&
            running.Sections.Single(s => s.Section == "Users").Status == "Waiting for model" &&
            running.Sections.Single(s => s.Section == "Dns").Status == "Pending",
            "The activity page must show the live worker step and pending sections.");
        var runningMessages = await activityService.GetMessagesAsync(running.Activity!.RunId);
        Assert(runningMessages?.Prompt is not null && runningMessages.Prompt.Contains("alice", StringComparison.Ordinal) &&
            !runningMessages.Prompt.Contains("event-end-marker", StringComparison.Ordinal) &&
            !runningMessages.Prompt.Contains(eventTestPassword, StringComparison.Ordinal) && runningMessages.Response is null,
            "The current prompt must be available without stored credentials while the model is working.");
    }
    finally { blockingHandler.Release.TrySetResult(); }
    Assert(await processing, "The paused analysis should complete.");
    var finished = await activityService.GetAsync();
    var finishedMessages = await activityService.GetMessagesAsync(finished.Activity!.RunId);
    Assert(finished.Activity.Status == "Completed" && finishedMessages?.Response == "Detailed response" &&
        finished.Sections.Single(s => s.Section == "Users").Status == "Completed",
        "Completed model responses must be visible in activity logs.");
    var logUiServices = new ServiceCollection();
    logUiServices.AddLogging();
    logUiServices.AddInfrastructure(sqlConnection);
    logUiServices.AddSingleton(domainConfig);
    logUiServices.AddScoped<AiActivityService>();
    await using (var logProvider = logUiServices.BuildServiceProvider())
    await using (var logRenderer = new HtmlRenderer(logProvider, logProvider.GetRequiredService<ILoggerFactory>()))
    {
        var logHtml = await logRenderer.Dispatcher.InvokeAsync(async () =>
            (await logRenderer.RenderComponentAsync<AiLogs>()).ToHtmlString());
        Assert(logHtml.Contains("Current activity", StringComparison.Ordinal) &&
            logHtml.Contains("Detailed response", StringComparison.Ordinal) &&
            logHtml.Contains("View prompt and response", StringComparison.Ordinal) &&
            !logHtml.Contains("event-end-marker", StringComparison.Ordinal),
            "The logs page must render progress and avoid loading the full prompt by default.");
    }
    Assert(await activityService.GetMessagesAsync(Guid.NewGuid()) is null,
        "A changed activity must not return messages from another run.");
    var activityEntity = await database.AiInsightActivities.FindAsync(1);
    activityEntity!.Status = "Waiting";
    await database.SaveChangesAsync();
    await blockingProcessor.MarkInterruptedAsync(CancellationToken.None);
    Assert((await activityService.GetAsync()).Activity?.Status == "Interrupted",
        "A restarted worker must mark an unfinished activity interrupted.");
    var secureUi = new ServiceCollection();
    secureUi.AddLogging();
    secureUi.AddAuthorizationCore(options => options.AddPolicy("ConfigureWindgrassBPA", policy => policy.RequireRole("admin")));
    secureUi.AddInfrastructure(sqlConnection);
    secureUi.AddSingleton(domainConfig);
    secureUi.AddScoped<AiInsightService>();
    await using (var secureProvider = secureUi.BuildServiceProvider())
    await using (var secureRenderer = new HtmlRenderer(secureProvider, secureProvider.GetRequiredService<ILoggerFactory>()))
    {
        async Task<string> RenderInsight(bool admin)
        {
            var claims = admin ? new[] { new Claim(ClaimTypes.Role, "admin") } : Array.Empty<Claim>();
            var parameters = ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                ["Value"] = Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity(claims, "test")))),
                ["ChildContent"] = (RenderFragment)(builder =>
                {
                    builder.OpenComponent<WindgrassBPA.Web.Components.Shared.DiscoveryInsight>(0);
                    builder.AddAttribute(1, "Section", "Dns");
                    builder.CloseComponent();
                })
            });
            return await secureRenderer.Dispatcher.InvokeAsync(async () =>
                (await secureRenderer.RenderComponentAsync<CascadingValue<Task<AuthenticationState>>>(parameters)).ToHtmlString());
        }
        Assert((await RenderInsight(true)).Contains("Ollama answer", StringComparison.Ordinal),
            "Setup administrators must be able to view AI insights.");
        var ordinaryView = await RenderInsight(false);
        Assert(!ordinaryView.Contains("Ollama answer", StringComparison.Ordinal) &&
            ordinaryView.Contains("Only setup administrators", StringComparison.Ordinal),
            "Other users must not see insights that may contain event-log data.");
    }
    await aiProfiles.SetInsightProfileAsync(local.Id);
    Assert((await insights.GetAsync("Dns")).Status.Contains("earlier", StringComparison.Ordinal), "Old insights must be marked stale after regeneration.");
    aiHandler.Status = HttpStatusCode.ServiceUnavailable;
    Assert(await processor.ProcessNextAsync(), "Regeneration should queue a new insight.");
    Assert((await insights.GetAsync("Users")).Insight?.Error is not null, "Model failures must be displayed.");
    var failedActivity = (await activityService.GetAsync()).Activity;
    Assert(failedActivity?.Status == "Failed" && failedActivity.Error?.Contains("503", StringComparison.Ordinal) == true,
        "AI logs must report model failures with their actionable HTTP status.");
    aiHandler.Status = HttpStatusCode.OK;
    await aiProfiles.SetInsightProfileAsync(local.Id);
    var workerServices = new ServiceCollection();
    workerServices.AddLogging();
    workerServices.AddInfrastructure(sqlConnection);
    workerServices.AddSingleton(domainConfig);
    workerServices.AddScoped<AiAssistantProfileService>();
    workerServices.AddScoped(_ => new AiAssistantClient(new HttpClient(aiHandler), aiProfiles));
    workerServices.AddScoped<ComplianceService>();
    workerServices.AddScoped<AiInsightProcessor>();
    using (var workerProvider = workerServices.BuildServiceProvider())
    {
        var background = new AiInsightBackgroundService(workerProvider.GetRequiredService<IServiceScopeFactory>(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AiInsightBackgroundService>.Instance);
        var previousCalls = aiHandler.Calls;
        await background.StartAsync(CancellationToken.None);
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (aiHandler.Calls == previousCalls && DateTime.UtcNow < deadline) await Task.Delay(50);
            Assert(aiHandler.Calls > previousCalls, "The discovery service did not automatically start insight generation.");
        }
        finally { await background.StopAsync(CancellationToken.None); background.Dispose(); }
    }
    await aiProfiles.SetInsightProfileAsync(null);
    Assert(!await processor.ProcessNextAsync() && (await insights.GetAsync("Dns")).Insight is null,
        "Disabled insights must stop processing and not be displayed.");
    var aiUiServices = new ServiceCollection();
    aiUiServices.AddLogging();
    aiUiServices.AddInfrastructure(sqlConnection);
    aiUiServices.AddScoped<AiAssistantProfileService>();
    aiUiServices.AddScoped(_ => remoteClient);
    aiUiServices.AddSingleton<AiConnectionMonitor>();
    aiUiServices.AddSingleton<NavigationManager>(new TestNavigationManager());
    aiUiServices.AddSingleton(domainConfig);
    aiUiServices.AddScoped<DirectoryInventoryService>();
    aiUiServices.AddScoped<ComplianceService>();
    aiUiServices.AddScoped<AskAiService>();
    aiUiServices.AddScoped<AskAiNavigationState>();
    aiUiServices.AddScoped<ScheduleService>();
    aiUiServices.AddScoped<AutomatedQuestionService>();
    aiUiServices.AddScoped<WebhookService>();
    await using (var aiUiProvider = aiUiServices.BuildServiceProvider())
    await using (var renderer = new HtmlRenderer(aiUiProvider, aiUiProvider.GetRequiredService<ILoggerFactory>()))
    {
        var html = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<AssistantSettings>()).ToHtmlString());
        Assert(html.Contains("Local test", StringComparison.Ordinal) &&
            html.Contains("Remote AI", StringComparison.Ordinal) && html.Contains("Local LLM", StringComparison.Ordinal) &&
            html.Contains("Connection", StringComparison.Ordinal) &&
            html.Contains("Add assistant", StringComparison.Ordinal) && html.Contains("qwen3:14b", StringComparison.Ordinal) &&
            !html.Contains(testKey, StringComparison.Ordinal),
            "AI settings failed to render profiles or exposed an API key.");
        var editor = new AssistantSettings();
        void SetAssistantProperty(string property, object value) =>
            editor.GetType().GetProperty(property, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!.SetValue(editor, value);
        void SetAssistantField(string field, object? value) =>
            editor.GetType().GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(editor, value);
        SetAssistantProperty("WizardMode", true);
        SetAssistantProperty("Profiles", aiUiProvider.GetRequiredService<AiAssistantProfileService>());
        SetAssistantProperty("DatabaseStatus", aiUiProvider.GetRequiredService<DatabaseConfigurationStatus>());
        SetAssistantProperty("Logger", aiUiProvider.GetRequiredService<ILogger<AssistantSettings>>());
        SetAssistantProperty("Client", remoteClient);
        SetAssistantProperty("Monitor", aiUiProvider.GetRequiredService<AiConnectionMonitor>());
        var formState = editor.GetType().GetMethod("FormState", BindingFlags.Instance | BindingFlags.NonPublic)!;
        SetAssistantField("wizardInitial", formState.Invoke(editor, null));
        SetAssistantField("name", "Wizard test");
        SetAssistantField("model", "wizard-model");
        aiHandler.Status = HttpStatusCode.ServiceUnavailable;
        Assert(!await editor.SaveForWizardAsync() && await aiProfiles.GetInsightProfileIdAsync() is null,
            "The wizard must surface a failed connection test without enabling insights.");
        var wizardProfile = (await aiProfiles.GetAsync()).Single(p => p.Name == "Wizard test");
        aiHandler.Status = HttpStatusCode.OK;
        aiHandler.Response = "{\"models\":[{\"name\":\"wizard-model:latest\"}]}";
        Assert(await editor.SaveForWizardAsync() && await aiProfiles.GetInsightProfileIdAsync() == wizardProfile.Id &&
            (await aiProfiles.GetAsync()).Count(p => p.Name == "Wizard test") == 1,
            "A successful wizard retry must test and select the saved profile without duplicating it.");
        aiHandler.Response = "{\"message\":{\"role\":\"assistant\",\"content\":\"Header answer\"},\"done\":true}";
        var questionState = aiUiProvider.GetRequiredService<AskAiNavigationState>();
        questionState.Submit("How many users?");
        var askPage = await renderer.Dispatcher.InvokeAsync(() => renderer.RenderComponentAsync<AskAi>());
        var askHtml = await renderer.Dispatcher.InvokeAsync(askPage.ToHtmlString);
        Assert(askHtml.Contains("How many users?", StringComparison.Ordinal) && askHtml.Contains("Header answer", StringComparison.Ordinal) &&
            !askHtml.Contains("Automated questions", StringComparison.Ordinal),
            "Header questions must be answered on Ask AI without the moved scheduling editor.");
        await renderer.Dispatcher.InvokeAsync(() => questionState.Submit("How many computers?"));
        var deadline = DateTime.UtcNow.AddSeconds(5);
        do
        {
            await Task.Delay(25);
            askHtml = await renderer.Dispatcher.InvokeAsync(askPage.ToHtmlString);
        } while (!askHtml.Contains("How many computers?", StringComparison.Ordinal) && DateTime.UtcNow < deadline);
        Assert(askHtml.Contains("How many computers?", StringComparison.Ordinal),
            "A new header question must reach an already-open Ask AI page.");
        var schedulesHtml = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<Schedules>()).ToHtmlString());
        Assert(schedulesHtml.Contains("Automated questions", StringComparison.Ordinal),
            "Automated questions must be available under Schedules.");
        await aiProfiles.SetInsightProfileAsync(null);
        await aiProfiles.DeleteAsync(wizardProfile.Id);
    }
    await aiProfiles.DeleteAsync(local.Id);
    Assert((await aiProfiles.GetAsync()).Count == 0, "The AI profile was not removed.");
    Console.WriteLine("Passed SQL-backed module inventory and external-system tests.");
    Console.WriteLine("Passed protected AI profile CRUD, remote confirmation, and mocked provider requests.");
    Console.WriteLine("Passed automatic local insights, restricted worker access, regeneration, and version help.");
}

static void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

static async Task<T> ThrowsAsync<T>(Func<Task> action) where T : Exception
{
    try { await action(); }
    catch (T ex) { return ex; }
    throw new InvalidOperationException($"Expected {typeof(T).Name}.");
}

sealed class FakeHandler : HttpMessageHandler
{
    public Uri? RequestUri { get; private set; }
    public string? Body { get; private set; }
    public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        RequestUri = request.RequestUri;
        Body = await request.Content!.ReadAsStringAsync(cancellationToken);
        return new HttpResponseMessage(Status)
        {
            Content = new StringContent("{\"response\":\"A local answer\"}", Encoding.UTF8, "application/json")
        };
    }

}

sealed class ProviderHandler : HttpMessageHandler
{
    public int Calls { get; private set; }
    public Uri? Address { get; private set; }
    public string? Body { get; private set; }
    public HttpMethod? Method { get; private set; }
    public bool AutoFindings { get; set; }
    public string? Authorization { get; private set; }
    public string? ApiKey { get; private set; }
    public string? Version { get; private set; }
    public string Response { get; set; } = "{\"choices\":[{\"message\":{\"content\":\"OpenAI answer\"}}]}";
    public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Calls++;
        Address = request.RequestUri;
        Method = request.Method;
        Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        Authorization = request.Headers.Authorization?.ToString();
        ApiKey = request.Headers.TryGetValues("x-api-key", out var key) ? key.Single() : null;
        Version = request.Headers.TryGetValues("anthropic-version", out var version) ? version.Single() : null;
        var response = AutoFindings && Body?.Contains("Return ONLY a JSON object", StringComparison.Ordinal) == true
            ? JsonSerializer.Serialize(new { message = new { content = "{\"summary\":\"Findings summary\",\"findings\":[]}" }, done = true })
            : Response;
        return new HttpResponseMessage(Status) { Content = new StringContent(response, Encoding.UTF8, "application/json") };
    }
}

sealed class BlockingAiHandler : HttpMessageHandler
{
    public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Entered.TrySetResult();
        await Release.Task.WaitAsync(cancellationToken);
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"message\":{\"content\":\"Detailed response\"},\"done\":true}", Encoding.UTF8, "application/json")
        };
    }
}

sealed class BlockingReaderInterceptor : DbCommandInterceptor
{
    public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int blocked;

    public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref blocked, 1) == 0)
        {
            Entered.TrySetResult();
            await Release.Task.WaitAsync(cancellationToken);
        }
        return result;
    }
}

sealed class FakeNmapScanRunner : INmapScanRunner
{
    public int Calls { get; private set; }
    public bool Fail { get; set; }
    public Task<string> RunAsync(string host, CancellationToken token)
    {
        Calls++;
        if (Fail) throw new InvalidOperationException("Simulated Nmap failure");
        return Task.FromResult("simulated scan");
    }
}

sealed class TestNavigationManager : NavigationManager
{
    public TestNavigationManager() => Initialize("http://localhost/", "http://localhost/");

    protected override void NavigateToCore(string uri, bool forceLoad)
    {
        Uri = ToAbsoluteUri(uri).AbsoluteUri;
        NotifyLocationChanged(false);
    }

}

sealed class TestAuthenticationStateProvider : AuthenticationStateProvider
{
    public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
        Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity())));
}

sealed class TestNavigationInterception : INavigationInterception
{
    public Task EnableNavigationInterceptionAsync() => Task.CompletedTask;
}

sealed class TestScrollToLocationHash : IScrollToLocationHash
{
    public Task RefreshScrollPositionForHash(string locationAbsolute) => Task.CompletedTask;
}

sealed class TestJsRuntime : IJSRuntime
{
    public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args) =>
        throw new InvalidOperationException("JavaScript is not available during static rendering.");
    public ValueTask<TValue> InvokeAsync<TValue>(string identifier, CancellationToken cancellationToken, object?[]? args) =>
        throw new InvalidOperationException("JavaScript is not available during static rendering.");
}

sealed class FakeAutomatedAnswerer : IAutomatedQuestionAnswerer
{
    public bool Fail { get; set; }
    public Task<string> AskAsync(string question, CancellationToken token) =>
        Fail ? throw new InvalidOperationException("Test AI failure") : Task.FromResult("Test answer");
}

sealed class FakeExecutor : IReadOnlyPowerShellDiscoveryExecutor
{
    public bool Fail { get; set; }
    public string Json { get; set; } = "[{\"Name\":\"example.test\",\"Type\":\"AD-integrated zone\",\"Detail\":null,\"Related\":null}]";

    public Task<string> ExecuteAsync(PowerShellDiscoveryCommand command, string domainName, CancellationToken cancellationToken) =>
        Fail
            ? throw new InvalidOperationException("Simulated module failure")
            : Task.FromResult(Json);
    public async IAsyncEnumerable<string> ExecuteItemsAsync(PowerShellDiscoveryCommand command, string domainName,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var json = await ExecuteAsync(command, domainName, cancellationToken);
        using var document = JsonDocument.Parse(json);
        foreach (var item in document.RootElement.EnumerateArray()) yield return item.GetRawText();
    }
}

sealed class LockSourceTestExecutor : IReadOnlyPowerShellDiscoveryExecutor
    {
        public int Calls { get; private set; }
        public List<string[]> Requests { get; } = [];
    public string LockedJson { get; set; } = "[]";
        public Task<string> ExecuteAsync(PowerShellDiscoveryCommand command, string domainName, CancellationToken cancellationToken)
        {
        if (command == PowerShellDiscoveryCommand.LockedUsers) return Task.FromResult(LockedJson);
            if (command != PowerShellDiscoveryCommand.LockedUserSources) throw new InvalidOperationException("Unexpected command.");
            var accounts = DiscoveryRunContext.GetLockedAccounts()!.ToArray();
            Requests.Add(accounts);
            Calls++;
            return Task.FromResult(JsonSerializer.Serialize(accounts.Select(name => new
            {
                Name = name, Source = name == "alice" ? "192.0.2.1" : null, Caller = "PC", Gap = (string?)null
            })));
        }
        public async IAsyncEnumerable<string> ExecuteItemsAsync(PowerShellDiscoveryCommand command, string domainName,
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.CompletedTask;
            throw new NotSupportedException();
    #pragma warning disable CS0162
            yield break;
    #pragma warning restore CS0162
        }
    }
sealed class FakeToolInstaller : IWindowsToolInstaller
{
    public Task<string> InstallAsync(string tool, CancellationToken token) =>
        tool == InstallableTools.GroupPolicy
            ? throw new InvalidOperationException("Simulated install failure")
            : Task.FromResult("Installed");
}

sealed class CaptureLogger<T> : ILogger<T>
{
    public List<string> Messages { get; } = [];
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter) => Messages.Add(formatter(state, exception));
}

sealed class FakeEventCollector : IEventLogCollector
{
    public int Calls { get; private set; }
    public int[]? Ids { get; private set; }
    public string? Account { get; private set; }
    public string Xml { get; set; } = "<Event />";
    public Task<List<EventLogEntry>> ReadAsync(string controller, string log, int[] ids, DateTimeOffset from,
        DateTimeOffset to, string account, string protectedPassword, CancellationToken token)
    {
        Calls++;
        Ids = ids;
        Account = account;
        if (controller.StartsWith("dc2", StringComparison.Ordinal))
            throw new UnauthorizedAccessException("Access denied.");
        return Task.FromResult(new List<EventLogEntry>
        {
            new(controller, log, 4740, 1, to, "Test", new string('x', 5000) + "event-end-marker", Xml)
        });
    }
}

sealed class FakeWebhookSender : IWebhookSender
{
    public int Calls { get; private set; }
    public string? Last { get; private set; }
    public Task SendAsync(WebhookEndpoint endpoint, string subject, string body, CancellationToken token)
    {
        Calls++;
        Last = body.Split('\n', StringSplitOptions.RemoveEmptyEntries).Last();
        return Task.CompletedTask;
    }
}

sealed class FakeSmtpSender : ISmtpSender
{
    public bool Fail { get; set; }
    public int Calls { get; private set; }
    public Task SendAsync(SmtpSettings settings, EmailDelivery delivery, CancellationToken token)
    {
        Calls++;
        if (Fail) throw new System.Net.Mail.SmtpException("Simulated failure");
        return Task.CompletedTask;
    }
}

sealed class StreamingTestExecutor : IReadOnlyPowerShellDiscoveryExecutor
{
    public int Count { get; set; }
    public long Characters { get; private set; }
    public Task<string> ExecuteAsync(PowerShellDiscoveryCommand command, string domainName, CancellationToken cancellationToken) =>
        throw new NotSupportedException();
    public async IAsyncEnumerable<string> ExecuteItemsAsync(PowerShellDiscoveryCommand command, string domainName,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await Task.Yield();
        for (var i = 0; i < Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var json = JsonSerializer.Serialize(new
            {
                ObjectGuid = Guid.NewGuid(), SamAccountName = $"stream-test-{i}",
                DistinguishedName = $"CN=stream-test-{i},OU=Staff,DC=example,DC=test",
                DisplayName = new string('x', 8400), Enabled = true
            });
            Characters += json.Length;
            yield return json;
        }
    }
}

sealed class RecordStreamExecutor : IReadOnlyPowerShellDiscoveryExecutor
{
    public List<DiscoveryItem> Items { get; set; } = [];
    public bool Fail { get; set; }
    public Task<string> ExecuteAsync(PowerShellDiscoveryCommand command, string domainName, CancellationToken cancellationToken) =>
        throw new NotSupportedException();
    public async IAsyncEnumerable<string> ExecuteItemsAsync(PowerShellDiscoveryCommand command, string domainName,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await Task.Yield();
        foreach (var item in Items)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return JsonSerializer.Serialize(item);
        }
        if (Fail) throw new InvalidOperationException("Simulated streaming failure.");
    }
}

sealed class HeadHandler : HttpMessageHandler
{
    public int Calls { get; private set; }
    public HttpMethod? Method { get; private set; }
    public bool HadContent { get; private set; }
    public bool HadAuthorization { get; private set; }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Calls++;
        Method = request.Method;
        HadContent = request.Content is not null;
        HadAuthorization = request.Headers.Authorization is not null;
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
    }
}
