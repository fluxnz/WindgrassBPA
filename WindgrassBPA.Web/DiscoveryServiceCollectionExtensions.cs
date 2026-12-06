using WindgrassBPA.Discovery.PowerShell;
using WindgrassBPA.Infrastructure;

namespace WindgrassBPA.Web;

public static class DiscoveryServiceCollectionExtensions
{
    public static IServiceCollection AddWindgrassBPADiscoveryServices(
        this IServiceCollection services,
        IConfiguration configuration,
        bool runWorker = false)
    {
        var connectionString = configuration.GetConnectionString("WindgrassBPA");
        services.AddInfrastructure(connectionString);
        services.AddSingleton<MachineDomainJoinStatus>();
        services.AddSingleton<DomainConfiguration>();
        services.AddSingleton<DiscoveryReadiness>();
        services.AddScoped<AiAssistantProfileService>();
        services.AddScoped<AiInsightService>();
        services.AddScoped<AiActivityService>();
        services.AddScoped<AiInsightProcessor>();
        services.AddScoped<EventLogReportService>();
        services.AddScoped<ScheduleService>();
        services.AddScoped<SmtpReportingService>();
        services.AddSingleton<ISmtpSender, SmtpSender>();
        services.AddSingleton<IWebhookSender, WebhookSender>();
        services.AddScoped<WebhookService>();
        services.AddScoped<ComplianceService>();
        services.AddScoped<AskAiService>();
        services.AddScoped<AskAiNavigationState>();
        services.AddScoped<AutomatedQuestionService>();
        services.AddScoped<PrivilegedAccountsService>();
        services.AddScoped<IAutomatedQuestionAnswerer, AutomatedQuestionAnswerer>();
        services.AddScoped<SetupWizardService>();
        services.AddScoped<ToolInstallationService>();
        services.AddScoped<NmapScanService>();
        services.AddSingleton<INmapScanRunner, NmapScanRunner>();
        services.AddSingleton<AiConnectionMonitor>();
        if (!runWorker) services.AddHostedService(sp => sp.GetRequiredService<AiConnectionMonitor>());
        services.AddSingleton<IEventLogCollector, WindowsEventLogCollector>();
        services.AddHttpClient<AiAssistantClient>(client => client.Timeout = Timeout.InfiniteTimeSpan)
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
            {
                UseProxy = false, AllowAutoRedirect = false, UseCookies = false, UseDefaultCredentials = false
            });
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return services;
        }

        services.AddSingleton<IReadOnlyPowerShellDiscoveryExecutor, PowerShellDiscoveryExecutor>();
        if (runWorker)
        {
            services.AddHostedService<DiscoveryBackgroundService>();
            services.AddHostedService<NmapScanBackgroundService>();
            services.AddHostedService<AiInsightBackgroundService>();
            services.AddHostedService<LockedUsersBackgroundService>();
            services.AddHostedService<EventLogBackgroundService>();
            services.AddHostedService<ScheduleBackgroundService>();
            services.AddHostedService<AutomatedQuestionBackgroundService>();
            services.AddHostedService<SmtpDeliveryBackgroundService>();
        }

        return services;
    }
}
