using WindgrassBPA.Core.Entities;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Infrastructure.Data;

public sealed class WindgrassBPADbContext(DbContextOptions<WindgrassBPADbContext> options) : DbContext(options)
{
    public DbSet<Domain> Domains => Set<Domain>();

    public DbSet<DomainController> DomainControllers => Set<DomainController>();

    public DbSet<UserAccount> Users => Set<UserAccount>();

    public DbSet<ComputerAccount> Computers => Set<ComputerAccount>();

    public DbSet<SecurityGroup> Groups => Set<SecurityGroup>();

    public DbSet<OrganizationalUnit> OrganizationalUnits => Set<OrganizationalUnit>();

    public DbSet<Finding> Findings => Set<Finding>();
    public DbSet<AiFinding> AiFindings => Set<AiFinding>();

    public DbSet<FindingEvidence> FindingEvidence => Set<FindingEvidence>();

    public DbSet<ScanHistory> ScanHistory => Set<ScanHistory>();
    public DbSet<DiscoveryModuleSnapshot> DiscoveryModuleSnapshots => Set<DiscoveryModuleSnapshot>();
    public DbSet<ExternalSystem> ExternalSystems => Set<ExternalSystem>();
    public DbSet<AiAssistantProfile> AiAssistantProfiles => Set<AiAssistantProfile>();
    public DbSet<AiInsightConfiguration> AiInsightConfigurations => Set<AiInsightConfiguration>();
    public DbSet<AiDiscoveryInsight> AiDiscoveryInsights => Set<AiDiscoveryInsight>();
    public DbSet<AiInsightActivity> AiInsightActivities => Set<AiInsightActivity>();
    public DbSet<EventLogCredential> EventLogCredentials => Set<EventLogCredential>();
    public DbSet<EventLogReport> EventLogReports => Set<EventLogReport>();
    public DbSet<EventLogRun> EventLogRuns => Set<EventLogRun>();
    public DbSet<TaskSchedule> TaskSchedules => Set<TaskSchedule>();
    public DbSet<SmtpSettings> SmtpSettings => Set<SmtpSettings>();
    public DbSet<EmailDelivery> EmailDeliveries => Set<EmailDelivery>();
    public DbSet<DiscoveryRecord> DiscoveryRecords => Set<DiscoveryRecord>();
    public DbSet<FrameworkSelection> FrameworkSelections => Set<FrameworkSelection>();
    public DbSet<WebhookEndpoint> WebhookEndpoints => Set<WebhookEndpoint>();
    public DbSet<FrameworkControl> FrameworkControls => Set<FrameworkControl>();
    public DbSet<ScanSettings> ScanSettings => Set<ScanSettings>();
    public DbSet<ToolInstallRequest> ToolInstallRequests => Set<ToolInstallRequest>();
    public DbSet<NmapScan> NmapScans => Set<NmapScan>();
    public DbSet<AutomatedQuestion> AutomatedQuestions => Set<AutomatedQuestion>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<AutomatedQuestion>().Property(q => q.Question).HasMaxLength(500);
        modelBuilder.Entity<AutomatedQuestion>().Property(q => q.LastError).HasMaxLength(2000);
        modelBuilder.Entity<NmapScan>().Property(s => s.HostName).HasMaxLength(253);
        modelBuilder.Entity<NmapScan>().Property(s => s.Status).HasMaxLength(32);
        modelBuilder.Entity<NmapScan>().Property(s => s.Error).HasMaxLength(2000);
        modelBuilder.Entity<ToolInstallRequest>().HasKey(r => r.Tool);
        modelBuilder.Entity<ToolInstallRequest>().Property(r => r.Tool).HasMaxLength(32);
        modelBuilder.Entity<ToolInstallRequest>().Property(r => r.Status).HasMaxLength(32);
        modelBuilder.Entity<ToolInstallRequest>().Property(r => r.RequestedBy).HasMaxLength(256);
        modelBuilder.Entity<ToolInstallRequest>().Property(r => r.Result).HasMaxLength(2000);
        modelBuilder.Entity<Domain>()
            .HasIndex(domain => domain.DnsRoot)
            .IsUnique();

        modelBuilder.Entity<DomainController>()
            .HasOne<Domain>()
            .WithMany()
            .HasForeignKey(controller => controller.DomainId)
            .OnDelete(DeleteBehavior.Restrict);
        modelBuilder.Entity<UserAccount>()
            .HasOne<Domain>()
            .WithMany()
            .HasForeignKey(user => user.DomainId)
            .OnDelete(DeleteBehavior.Restrict);
        modelBuilder.Entity<ComputerAccount>()
            .HasOne<Domain>()
            .WithMany()
            .HasForeignKey(computer => computer.DomainId)
            .OnDelete(DeleteBehavior.Restrict);
        modelBuilder.Entity<SecurityGroup>()
            .HasOne<Domain>()
            .WithMany()
            .HasForeignKey(group => group.DomainId)
            .OnDelete(DeleteBehavior.Restrict);
        modelBuilder.Entity<OrganizationalUnit>()
            .HasOne<Domain>()
            .WithMany()
            .HasForeignKey(unit => unit.DomainId)
            .OnDelete(DeleteBehavior.Restrict);
        modelBuilder.Entity<Finding>()
            .HasOne<Domain>()
            .WithMany()
            .HasForeignKey(finding => finding.DomainId)
            .OnDelete(DeleteBehavior.Restrict);
        modelBuilder.Entity<ScanHistory>()
            .HasOne<Domain>()
            .WithMany()
            .HasForeignKey(scan => scan.DomainId)
            .OnDelete(DeleteBehavior.Restrict);

        modelBuilder.Entity<DomainController>().HasKey(controller => controller.ObjectGuid);
        modelBuilder.Entity<UserAccount>().HasKey(user => user.ObjectGuid);
        modelBuilder.Entity<ComputerAccount>().HasKey(computer => computer.ObjectGuid);
        modelBuilder.Entity<SecurityGroup>().HasKey(group => group.ObjectGuid);
        modelBuilder.Entity<OrganizationalUnit>().HasKey(unit => unit.ObjectGuid);

        modelBuilder.Entity<DomainController>()
            .HasIndex(controller => new { controller.DomainId, controller.HostName })
            .IsUnique();
        modelBuilder.Entity<UserAccount>()
            .HasIndex(user => new { user.DomainId, user.SamAccountName })
            .IsUnique();
        modelBuilder.Entity<UserAccount>().Property(user => user.ParentContainerHash).HasMaxLength(64);
        modelBuilder.Entity<UserAccount>().HasIndex(user => new { user.DomainId, user.ParentContainerHash });
        modelBuilder.Entity<ComputerAccount>()
            .HasIndex(computer => new { computer.DomainId, computer.SamAccountName })
            .IsUnique();
        modelBuilder.Entity<ComputerAccount>().Property(computer => computer.ParentContainerHash).HasMaxLength(64);
        modelBuilder.Entity<ComputerAccount>().HasIndex(computer => new { computer.DomainId, computer.ParentContainerHash });
        modelBuilder.Entity<SecurityGroup>()
            .HasIndex(group => new { group.DomainId, group.SamAccountName })
            .IsUnique();
        modelBuilder.Entity<SecurityGroup>().Property(group => group.ParentContainerHash).HasMaxLength(64);
        modelBuilder.Entity<SecurityGroup>().HasIndex(group => new { group.DomainId, group.ParentContainerHash });

        modelBuilder.Entity<GroupMembership>()
            .HasKey(membership => new { membership.GroupObjectGuid, membership.MemberObjectGuid });

        modelBuilder.Entity<SecurityGroup>()
            .HasMany(group => group.Memberships)
            .WithOne(membership => membership.Group)
            .HasForeignKey(membership => membership.GroupObjectGuid)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<Finding>()
            .HasMany(finding => finding.Evidence)
            .WithOne()
            .HasForeignKey(evidence => evidence.FindingId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<Finding>()
            .HasIndex(finding => new { finding.DomainId, finding.Status, finding.Severity });
        modelBuilder.Entity<AiFinding>().HasOne<Domain>().WithMany().HasForeignKey(finding => finding.DomainId)
            .OnDelete(DeleteBehavior.Restrict);
        modelBuilder.Entity<AiFinding>().Property(finding => finding.Key).HasMaxLength(200);
        modelBuilder.Entity<AiFinding>().Property(finding => finding.Title).HasMaxLength(500);
        modelBuilder.Entity<AiFinding>().Property(finding => finding.Source).HasMaxLength(64);
        modelBuilder.Entity<AiFinding>().HasIndex(finding => new { finding.DomainId, finding.Key }).IsUnique();
        modelBuilder.Entity<AiFinding>().HasIndex(finding => new { finding.DomainId, finding.Status });

        modelBuilder.Entity<ScanHistory>()
            .HasIndex(scan => new { scan.DomainId, scan.StartedAtUtc });

        modelBuilder.Entity<DiscoveryModuleSnapshot>()
            .HasKey(snapshot => new { snapshot.DomainId, snapshot.Module });
        modelBuilder.Entity<DiscoveryModuleSnapshot>()
            .Property(snapshot => snapshot.Module).HasMaxLength(64);
        modelBuilder.Entity<DiscoveryModuleSnapshot>()
            .HasOne<Domain>().WithMany().HasForeignKey(snapshot => snapshot.DomainId)
            .OnDelete(DeleteBehavior.Restrict);
        modelBuilder.Entity<ExternalSystem>().Property(system => system.Name).HasMaxLength(200);
        modelBuilder.Entity<ExternalSystem>().Property(system => system.Address).HasMaxLength(2048);
        modelBuilder.Entity<ExternalSystem>().Property(system => system.Description).HasMaxLength(1000);
        modelBuilder.Entity<AiAssistantProfile>().Property(profile => profile.Name).HasMaxLength(200);
        modelBuilder.Entity<AiAssistantProfile>().Property(profile => profile.Location).HasMaxLength(16);
        modelBuilder.Entity<AiAssistantProfile>().Property(profile => profile.Provider).HasMaxLength(32);
        modelBuilder.Entity<AiAssistantProfile>().Property(profile => profile.BaseAddress).HasMaxLength(2048);
        modelBuilder.Entity<AiAssistantProfile>().Property(profile => profile.Model).HasMaxLength(128);
        modelBuilder.Entity<AiInsightConfiguration>().Property(settings => settings.Id).ValueGeneratedNever();
        modelBuilder.Entity<AiDiscoveryInsight>().HasKey(insight => new { insight.DomainId, insight.Section });
        modelBuilder.Entity<AiDiscoveryInsight>().Property(insight => insight.Section).HasMaxLength(64);
        modelBuilder.Entity<AiDiscoveryInsight>().Property(insight => insight.Text).HasMaxLength(8000);
        modelBuilder.Entity<AiDiscoveryInsight>().Property(insight => insight.Error).HasMaxLength(500);
        modelBuilder.Entity<FrameworkSelection>().Property(item => item.Id).HasMaxLength(64);
        modelBuilder.Entity<ScanSettings>().Property(item => item.Id).ValueGeneratedNever();
        modelBuilder.Entity<ScanSettings>().Property(item => item.WorkerIdentity).HasMaxLength(256);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.FrameworkId).HasMaxLength(64);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.ControlId).HasMaxLength(64);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.Title).HasMaxLength(300);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.Profile).HasMaxLength(16);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.EvidenceKey).HasMaxLength(300);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.Operator).HasMaxLength(16);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.Expected).HasMaxLength(500);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.Severity).HasMaxLength(16);
        modelBuilder.Entity<FrameworkControl>().Property(item => item.Source).HasMaxLength(16);
        modelBuilder.Entity<FrameworkControl>().HasIndex(item => new { item.FrameworkId, item.ControlId }).IsUnique();
        modelBuilder.Entity<WebhookEndpoint>().Property(item => item.Kind).HasMaxLength(32);
        modelBuilder.Entity<WebhookEndpoint>().Property(item => item.Name).HasMaxLength(100);
        modelBuilder.Entity<WebhookEndpoint>().Property(item => item.Url).HasMaxLength(2000);
        modelBuilder.Entity<WebhookEndpoint>().Property(item => item.Target).HasMaxLength(200);
        modelBuilder.Entity<WebhookEndpoint>().Property(item => item.Sender).HasMaxLength(200);
        modelBuilder.Entity<WebhookEndpoint>().HasIndex(item => item.Name).IsUnique();
        modelBuilder.Entity<AiInsightActivity>().Property(activity => activity.Id).ValueGeneratedNever();
        modelBuilder.Entity<AiInsightActivity>().Property(activity => activity.Section).HasMaxLength(64);
        modelBuilder.Entity<AiInsightActivity>().Property(activity => activity.Model).HasMaxLength(128);
        modelBuilder.Entity<AiInsightActivity>().Property(activity => activity.Status).HasMaxLength(32);
        modelBuilder.Entity<AiInsightActivity>().Property(activity => activity.Error).HasMaxLength(500);
        modelBuilder.Entity<EventLogCredential>().Property(item => item.Id).ValueGeneratedNever();
        modelBuilder.Entity<EventLogCredential>().Property(item => item.Account).HasMaxLength(256);
        modelBuilder.Entity<EventLogReport>().Property(item => item.Name).HasMaxLength(200);
        modelBuilder.Entity<EventLogReport>().Property(item => item.LogName).HasMaxLength(32);
        modelBuilder.Entity<EventLogReport>().Property(item => item.EventIds).HasMaxLength(1000);
        modelBuilder.Entity<EventLogReport>().Property(item => item.Timeframe).HasMaxLength(8);
        modelBuilder.Entity<EventLogRun>().Property(item => item.ReportName).HasMaxLength(200);
        modelBuilder.Entity<EventLogRun>().Property(item => item.LogName).HasMaxLength(32);
        modelBuilder.Entity<EventLogRun>().Property(item => item.EventIds).HasMaxLength(1000);
        modelBuilder.Entity<EventLogRun>().Property(item => item.Timeframe).HasMaxLength(8);
        modelBuilder.Entity<EventLogRun>().Property(item => item.Status).HasMaxLength(16);
        modelBuilder.Entity<EventLogRun>().HasIndex(item => new { item.Status, item.QueuedAtUtc });
        modelBuilder.Entity<TaskSchedule>().Property(item => item.Id).HasMaxLength(80);
        modelBuilder.Entity<TaskSchedule>().Property(item => item.RowVersion).IsRowVersion();
        modelBuilder.Entity<TaskSchedule>().HasIndex(item => item.NextRunAtUtc);
        modelBuilder.Entity<SmtpSettings>().Property(item => item.Id).ValueGeneratedNever();
        modelBuilder.Entity<SmtpSettings>().Property(item => item.Host).HasMaxLength(253);
        modelBuilder.Entity<SmtpSettings>().Property(item => item.FromAddress).HasMaxLength(320);
        modelBuilder.Entity<SmtpSettings>().Property(item => item.UserName).HasMaxLength(320);
        modelBuilder.Entity<EmailDelivery>().Property(item => item.Subject).HasMaxLength(300);
        modelBuilder.Entity<EmailDelivery>().Property(item => item.Status).HasMaxLength(16);
        modelBuilder.Entity<EmailDelivery>().Property(item => item.LockAccount).HasMaxLength(256);
        modelBuilder.Entity<EmailDelivery>().HasIndex(item => new { item.Status, item.NextAttemptAtUtc });
        modelBuilder.Entity<DiscoveryRecord>().Property(item => item.Module).HasMaxLength(64);
        modelBuilder.Entity<DiscoveryRecord>().Property(item => item.NameHash).HasMaxLength(64);
        modelBuilder.Entity<DiscoveryRecord>().Property(item => item.RelatedHash).HasMaxLength(64);
        modelBuilder.Entity<DiscoveryRecord>().HasIndex(item => new { item.DomainId, item.Module, item.Generation, item.NameHash });
        modelBuilder.Entity<DiscoveryRecord>().HasIndex(item => new { item.DomainId, item.Module, item.Generation, item.RelatedHash });

        base.OnModelCreating(modelBuilder);
    }
}
