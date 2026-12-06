using WindgrassBPA.Web;
using WindgrassBPA.Infrastructure;

var toolInstaller = args.Contains("--tool-installer", StringComparer.Ordinal);
var builder = toolInstaller
    ? Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
    {
        Args = args.Where(a => a != "--tool-installer").ToArray(),
        ContentRootPath = AppContext.BaseDirectory
    })
    : Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = toolInstaller ? "WindgrassBPAToolInstaller" : "WindgrassBPA Discovery";
});
if (toolInstaller)
{
    builder.Services.AddInfrastructure(builder.Configuration.GetConnectionString("WindgrassBPA"));
    builder.Services.AddSingleton<IWindowsToolInstaller, WindowsToolInstaller>();
    builder.Services.AddHostedService<ToolInstallBackgroundService>();
}
else builder.Services.AddWindgrassBPADiscoveryServices(builder.Configuration, runWorker: true);

await builder.Build().RunAsync();
