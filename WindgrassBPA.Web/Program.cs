using WindgrassBPA.Web.Components;
using WindgrassBPA.Web;
using WindgrassBPA.Infrastructure;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Components.Authorization;

var builder = WebApplication.CreateBuilder(args);
var connectionString = builder.Configuration.GetConnectionString("WindgrassBPA");
var setupGroupSid = builder.Configuration["SetupGroupSid"];
var loopbackOnly = builder.Configuration.GetValue<bool>("WindgrassBPA:LoopbackOnly");

builder.Services
    .AddAuthentication(NegotiateDefaults.AuthenticationScheme)
    .AddNegotiate();
builder.Services.AddAuthorization(options =>
    options.AddPolicy("ConfigureWindgrassBPA", policy => policy.RequireAuthenticatedUser()
        .RequireAssertion(context =>
            !string.IsNullOrWhiteSpace(setupGroupSid)
                ? context.User.IsInRole(setupGroupSid)
                : context.User.IsInRole(@"BUILTIN\Administrators") ||
                  context.User.IsInRole("S-1-5-32-544"))));
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<DiscoveryQueueService>();
builder.Services.AddScoped<DirectoryInventoryService>();
builder.Services.AddScoped<InventoryExplorerService>();
builder.Services.AddScoped<ExternalSystemService>();
builder.Services.AddHttpClient<ExternalSystemProbe>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(10);
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
{
    UseProxy = false,
    AllowAutoRedirect = false,
    UseCookies = false,
    UseDefaultCredentials = false
});
builder.Services.AddHttpClient<LocalAiService>(client =>
{
    client.BaseAddress = new Uri("http://127.0.0.1:11434/");
    client.Timeout = TimeSpan.FromMinutes(2);
}).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
{
    UseProxy = false,
    AllowAutoRedirect = false,
    UseCookies = false,
    UseDefaultCredentials = false
});
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddWindgrassBPADiscoveryServices(builder.Configuration);

var app = builder.Build();
if (string.IsNullOrWhiteSpace(connectionString))
{
    app.Logger.LogWarning("SQL Server is not configured. Persistence features are unavailable.");
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseHttpsRedirection();
app.Use(async (context, next) =>
{
    if (!TransportSecurity.IsAllowed(context, loopbackOnly))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsync(loopbackOnly
            ? "Remote access is not enabled for this installation."
            : "HTTPS is required for remote access.");
        return;
    }
    await next();
});
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();

app.MapGet("/event-logs/runs/{id:guid}/export", async (Guid id, EventLogReportService reports, HttpContext context, CancellationToken token) =>
{
    var run = await reports.GetRunAsync(id, token);
    context.Response.Headers.CacheControl = "no-store";
    return Results.File(EventLogExport.Serialize(run), "application/json", $"event-log-{id}.json");
}).RequireAuthorization("ConfigureWindgrassBPA");

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode()
    .RequireAuthorization();

app.Run();
