IF OBJECT_ID(N'[__EFMigrationsHistory]') IS NULL
BEGIN
    CREATE TABLE [__EFMigrationsHistory] (
        [MigrationId] nvarchar(150) NOT NULL,
        [ProductVersion] nvarchar(32) NOT NULL,
        CONSTRAINT [PK___EFMigrationsHistory] PRIMARY KEY ([MigrationId])
    );
END;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [Domains] (
        [Id] uniqueidentifier NOT NULL,
        [DnsRoot] nvarchar(450) NOT NULL,
        [DomainSid] nvarchar(max) NULL,
        [CreatedAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_Domains] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [Computers] (
        [ObjectGuid] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [Sid] nvarchar(max) NULL,
        [DistinguishedName] nvarchar(max) NOT NULL,
        [SamAccountName] nvarchar(450) NOT NULL,
        [DnsHostName] nvarchar(max) NULL,
        [OperatingSystem] nvarchar(max) NULL,
        [Enabled] bit NOT NULL,
        [LastLogonAtUtc] datetimeoffset NULL,
        [LastSeenAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_Computers] PRIMARY KEY ([ObjectGuid]),
        CONSTRAINT [FK_Computers_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [DomainControllers] (
        [ObjectGuid] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [HostName] nvarchar(450) NOT NULL,
        [DistinguishedName] nvarchar(max) NOT NULL,
        [IsGlobalCatalog] bit NOT NULL,
        [LastSeenAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_DomainControllers] PRIMARY KEY ([ObjectGuid]),
        CONSTRAINT [FK_DomainControllers_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [Findings] (
        [Id] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [ObjectGuid] uniqueidentifier NULL,
        [ObjectType] nvarchar(max) NULL,
        [Category] nvarchar(max) NOT NULL,
        [Title] nvarchar(max) NOT NULL,
        [Description] nvarchar(max) NOT NULL,
        [Severity] int NOT NULL,
        [Status] int NOT NULL,
        [SourceModule] nvarchar(max) NOT NULL,
        [DetectedAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_Findings] PRIMARY KEY ([Id]),
        CONSTRAINT [FK_Findings_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [Groups] (
        [ObjectGuid] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [Sid] nvarchar(max) NULL,
        [DistinguishedName] nvarchar(max) NOT NULL,
        [SamAccountName] nvarchar(450) NOT NULL,
        [Description] nvarchar(max) NULL,
        [LastSeenAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_Groups] PRIMARY KEY ([ObjectGuid]),
        CONSTRAINT [FK_Groups_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [OrganizationalUnits] (
        [ObjectGuid] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [DistinguishedName] nvarchar(max) NOT NULL,
        [Name] nvarchar(max) NULL,
        [LastSeenAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_OrganizationalUnits] PRIMARY KEY ([ObjectGuid]),
        CONSTRAINT [FK_OrganizationalUnits_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [ScanHistory] (
        [Id] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [Module] nvarchar(max) NOT NULL,
        [Status] int NOT NULL,
        [StartedAtUtc] datetimeoffset NOT NULL,
        [CompletedAtUtc] datetimeoffset NULL,
        [ErrorSummary] nvarchar(max) NULL,
        CONSTRAINT [PK_ScanHistory] PRIMARY KEY ([Id]),
        CONSTRAINT [FK_ScanHistory_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [Users] (
        [ObjectGuid] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [Sid] nvarchar(max) NULL,
        [DistinguishedName] nvarchar(max) NOT NULL,
        [SamAccountName] nvarchar(450) NOT NULL,
        [UserPrincipalName] nvarchar(max) NULL,
        [DisplayName] nvarchar(max) NULL,
        [Enabled] bit NOT NULL,
        [PasswordNeverExpires] bit NOT NULL,
        [LastLogonAtUtc] datetimeoffset NULL,
        [LastSeenAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_Users] PRIMARY KEY ([ObjectGuid]),
        CONSTRAINT [FK_Users_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [FindingEvidence] (
        [Id] uniqueidentifier NOT NULL,
        [FindingId] uniqueidentifier NOT NULL,
        [Source] nvarchar(max) NOT NULL,
        [Detail] nvarchar(max) NOT NULL,
        [CollectedAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_FindingEvidence] PRIMARY KEY ([Id]),
        CONSTRAINT [FK_FindingEvidence_Findings_FindingId] FOREIGN KEY ([FindingId]) REFERENCES [Findings] ([Id]) ON DELETE CASCADE
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE TABLE [GroupMembership] (
        [GroupObjectGuid] uniqueidentifier NOT NULL,
        [MemberObjectGuid] uniqueidentifier NOT NULL,
        [MemberObjectType] nvarchar(max) NOT NULL,
        CONSTRAINT [PK_GroupMembership] PRIMARY KEY ([GroupObjectGuid], [MemberObjectGuid]),
        CONSTRAINT [FK_GroupMembership_Groups_GroupObjectGuid] FOREIGN KEY ([GroupObjectGuid]) REFERENCES [Groups] ([ObjectGuid]) ON DELETE CASCADE
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE UNIQUE INDEX [IX_Computers_DomainId_SamAccountName] ON [Computers] ([DomainId], [SamAccountName]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE UNIQUE INDEX [IX_DomainControllers_DomainId_HostName] ON [DomainControllers] ([DomainId], [HostName]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE UNIQUE INDEX [IX_Domains_DnsRoot] ON [Domains] ([DnsRoot]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE INDEX [IX_FindingEvidence_FindingId] ON [FindingEvidence] ([FindingId]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE INDEX [IX_Findings_DomainId_Status_Severity] ON [Findings] ([DomainId], [Status], [Severity]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE UNIQUE INDEX [IX_Groups_DomainId_SamAccountName] ON [Groups] ([DomainId], [SamAccountName]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE INDEX [IX_OrganizationalUnits_DomainId] ON [OrganizationalUnits] ([DomainId]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE INDEX [IX_ScanHistory_DomainId_StartedAtUtc] ON [ScanHistory] ([DomainId], [StartedAtUtc]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    CREATE UNIQUE INDEX [IX_Users_DomainId_SamAccountName] ON [Users] ([DomainId], [SamAccountName]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202232032_InitialDirectorySchema'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261202232032_InitialDirectorySchema', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202235055_ExpandedDiscovery'
)
BEGIN
    CREATE TABLE [DiscoveryModuleSnapshots] (
        [DomainId] uniqueidentifier NOT NULL,
        [Module] nvarchar(64) NOT NULL,
        [DataJson] nvarchar(max) NULL,
        [LastAttemptAtUtc] datetimeoffset NOT NULL,
        [LastSuccessAtUtc] datetimeoffset NULL,
        [Error] nvarchar(max) NULL,
        CONSTRAINT [PK_DiscoveryModuleSnapshots] PRIMARY KEY ([DomainId], [Module]),
        CONSTRAINT [FK_DiscoveryModuleSnapshots_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202235055_ExpandedDiscovery'
)
BEGIN
    CREATE TABLE [ExternalSystems] (
        [Id] uniqueidentifier NOT NULL,
        [Name] nvarchar(200) NOT NULL,
        [Address] nvarchar(2048) NOT NULL,
        [Description] nvarchar(1000) NULL,
        CONSTRAINT [PK_ExternalSystems] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261202235055_ExpandedDiscovery'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261202235055_ExpandedDiscovery', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203000158_AiAssistantProfiles'
)
BEGIN
    CREATE TABLE [AiAssistantProfiles] (
        [Id] uniqueidentifier NOT NULL,
        [Name] nvarchar(200) NOT NULL,
        [Location] nvarchar(16) NOT NULL,
        [Provider] nvarchar(32) NOT NULL,
        [BaseAddress] nvarchar(2048) NOT NULL,
        [Model] nvarchar(128) NOT NULL,
        [ProtectedApiKey] nvarchar(max) NULL,
        [Revision] uniqueidentifier NOT NULL,
        CONSTRAINT [PK_AiAssistantProfiles] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203000158_AiAssistantProfiles'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203000158_AiAssistantProfiles', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203002524_AutomaticInsights'
)
BEGIN
    CREATE TABLE [AiDiscoveryInsights] (
        [DomainId] uniqueidentifier NOT NULL,
        [Section] nvarchar(64) NOT NULL,
        [ScanId] uniqueidentifier NOT NULL,
        [ProfileRevision] uniqueidentifier NOT NULL,
        [ConfigurationRevision] uniqueidentifier NOT NULL,
        [GeneratedAtUtc] datetimeoffset NOT NULL,
        [Text] nvarchar(max) NULL,
        [Error] nvarchar(500) NULL,
        CONSTRAINT [PK_AiDiscoveryInsights] PRIMARY KEY ([DomainId], [Section])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203002524_AutomaticInsights'
)
BEGIN
    CREATE TABLE [AiInsightConfigurations] (
        [Id] int NOT NULL,
        [ProfileId] uniqueidentifier NULL,
        [Revision] uniqueidentifier NOT NULL,
        CONSTRAINT [PK_AiInsightConfigurations] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203002524_AutomaticInsights'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203002524_AutomaticInsights', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203032121_EventLogReports'
)
BEGIN
    CREATE TABLE [EventLogCredentials] (
        [Id] int NOT NULL,
        [Account] nvarchar(256) NOT NULL,
        [ProtectedPassword] nvarchar(max) NOT NULL,
        CONSTRAINT [PK_EventLogCredentials] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203032121_EventLogReports'
)
BEGIN
    CREATE TABLE [EventLogReports] (
        [Id] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [Name] nvarchar(200) NOT NULL,
        [ControllersJson] nvarchar(max) NOT NULL,
        [LogName] nvarchar(32) NOT NULL,
        [EventIds] nvarchar(1000) NOT NULL,
        [Timeframe] nvarchar(8) NOT NULL,
        CONSTRAINT [PK_EventLogReports] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203032121_EventLogReports'
)
BEGIN
    CREATE TABLE [EventLogRuns] (
        [Id] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [ReportId] uniqueidentifier NOT NULL,
        [ReportName] nvarchar(200) NOT NULL,
        [ControllersJson] nvarchar(max) NOT NULL,
        [LogName] nvarchar(32) NOT NULL,
        [EventIds] nvarchar(1000) NOT NULL,
        [Timeframe] nvarchar(8) NOT NULL,
        [Status] nvarchar(16) NOT NULL,
        [QueuedAtUtc] datetimeoffset NOT NULL,
        [StartedAtUtc] datetimeoffset NULL,
        [CompletedAtUtc] datetimeoffset NULL,
        [FromUtc] datetimeoffset NULL,
        [ResultsJson] nvarchar(max) NULL,
        [Error] nvarchar(max) NULL,
        [AiInsight] nvarchar(max) NULL,
        [AiError] nvarchar(max) NULL,
        CONSTRAINT [PK_EventLogRuns] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203032121_EventLogReports'
)
BEGIN
    CREATE INDEX [IX_EventLogRuns_Status_QueuedAtUtc] ON [EventLogRuns] ([Status], [QueuedAtUtc]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203032121_EventLogReports'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203032121_EventLogReports', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203040659_RepeatingSchedules'
)
BEGIN
    CREATE TABLE [TaskSchedules] (
        [Id] nvarchar(80) NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [ReportId] uniqueidentifier NULL,
        [IntervalMinutes] int NOT NULL,
        [NextRunAtUtc] datetimeoffset NOT NULL,
        [LastError] nvarchar(max) NULL,
        [RowVersion] rowversion NOT NULL,
        CONSTRAINT [PK_TaskSchedules] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203040659_RepeatingSchedules'
)
BEGIN
    CREATE INDEX [IX_TaskSchedules_NextRunAtUtc] ON [TaskSchedules] ([NextRunAtUtc]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203040659_RepeatingSchedules'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203040659_RepeatingSchedules', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    ALTER TABLE [Users] ADD [Country] nvarchar(max) NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    ALTER TABLE [Users] ADD [Office] nvarchar(max) NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    ALTER TABLE [Users] ADD [ParentContainerDn] nvarchar(max) NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    ALTER TABLE [Users] ADD [ParentContainerHash] nvarchar(64) NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    ALTER TABLE [Groups] ADD [ParentContainerDn] nvarchar(max) NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    ALTER TABLE [Groups] ADD [ParentContainerHash] nvarchar(64) NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    ALTER TABLE [Computers] ADD [ParentContainerDn] nvarchar(max) NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    ALTER TABLE [Computers] ADD [ParentContainerHash] nvarchar(64) NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    CREATE INDEX [IX_Users_DomainId_ParentContainerHash] ON [Users] ([DomainId], [ParentContainerHash]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    CREATE INDEX [IX_Groups_DomainId_ParentContainerHash] ON [Groups] ([DomainId], [ParentContainerHash]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    CREATE INDEX [IX_Computers_DomainId_ParentContainerHash] ON [Computers] ([DomainId], [ParentContainerHash]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203041250_InventoryExplorer'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203041250_InventoryExplorer', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042029_SmtpReporting'
)
BEGIN
    ALTER TABLE [EventLogRuns] ADD [EmailOnCompletion] bit NOT NULL DEFAULT CAST(0 AS bit);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042029_SmtpReporting'
)
BEGIN
    ALTER TABLE [EventLogReports] ADD [EmailOnCompletion] bit NOT NULL DEFAULT CAST(0 AS bit);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042029_SmtpReporting'
)
BEGIN
    CREATE TABLE [EmailDeliveries] (
        [Id] uniqueidentifier NOT NULL,
        [Subject] nvarchar(300) NOT NULL,
        [Body] nvarchar(max) NOT NULL,
        [Recipients] nvarchar(max) NOT NULL,
        [Status] nvarchar(16) NOT NULL,
        [Attempts] int NOT NULL,
        [CreatedAtUtc] datetimeoffset NOT NULL,
        [NextAttemptAtUtc] datetimeoffset NOT NULL,
        [SentAtUtc] datetimeoffset NULL,
        [Error] nvarchar(max) NULL,
        [LockAccount] nvarchar(256) NULL,
        [LockSinceUtc] datetimeoffset NULL,
        CONSTRAINT [PK_EmailDeliveries] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042029_SmtpReporting'
)
BEGIN
    CREATE TABLE [SmtpSettings] (
        [Id] int NOT NULL,
        [Host] nvarchar(253) NOT NULL,
        [Port] int NOT NULL,
        [UseTls] bit NOT NULL,
        [FromAddress] nvarchar(320) NOT NULL,
        [Recipients] nvarchar(max) NOT NULL,
        [UserName] nvarchar(320) NULL,
        [ProtectedPassword] nvarchar(max) NULL,
        [LockedAccounts] nvarchar(max) NOT NULL,
        [SensitiveGroups] nvarchar(max) NOT NULL,
        CONSTRAINT [PK_SmtpSettings] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042029_SmtpReporting'
)
BEGIN
    CREATE INDEX [IX_EmailDeliveries_Status_NextAttemptAtUtc] ON [EmailDeliveries] ([Status], [NextAttemptAtUtc]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042029_SmtpReporting'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203042029_SmtpReporting', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042457_StreamedDiscoveryRecords'
)
BEGIN
    ALTER TABLE [DiscoveryModuleSnapshots] ADD [Generation] uniqueidentifier NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042457_StreamedDiscoveryRecords'
)
BEGIN
    CREATE TABLE [DiscoveryRecords] (
        [Id] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [Module] nvarchar(64) NOT NULL,
        [Generation] uniqueidentifier NOT NULL,
        [Name] nvarchar(max) NOT NULL,
        [Type] nvarchar(max) NOT NULL,
        [Detail] nvarchar(max) NULL,
        [Related] nvarchar(max) NULL,
        [NameHash] nvarchar(64) NULL,
        [RelatedHash] nvarchar(64) NULL,
        CONSTRAINT [PK_DiscoveryRecords] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042457_StreamedDiscoveryRecords'
)
BEGIN
    CREATE INDEX [IX_DiscoveryRecords_DomainId_Module_Generation_NameHash] ON [DiscoveryRecords] ([DomainId], [Module], [Generation], [NameHash]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042457_StreamedDiscoveryRecords'
)
BEGIN
    CREATE INDEX [IX_DiscoveryRecords_DomainId_Module_Generation_RelatedHash] ON [DiscoveryRecords] ([DomainId], [Module], [Generation], [RelatedHash]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203042457_StreamedDiscoveryRecords'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203042457_StreamedDiscoveryRecords', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203084505_AiInsightActivity'
)
BEGIN
    CREATE TABLE [AiInsightActivities] (
        [Id] int NOT NULL,
        [RunId] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [ScanId] uniqueidentifier NOT NULL,
        [ProfileRevision] uniqueidentifier NOT NULL,
        [ConfigurationRevision] uniqueidentifier NOT NULL,
        [Section] nvarchar(64) NOT NULL,
        [Model] nvarchar(128) NOT NULL,
        [Status] nvarchar(32) NOT NULL,
        [StartedAtUtc] datetimeoffset NOT NULL,
        [UpdatedAtUtc] datetimeoffset NOT NULL,
        [Prompt] nvarchar(max) NULL,
        [Response] nvarchar(max) NULL,
        [Error] nvarchar(500) NULL,
        CONSTRAINT [PK_AiInsightActivities] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203084505_AiInsightActivity'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203084505_AiInsightActivity', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203093456_AiFindingAssessments'
)
BEGIN
    CREATE TABLE [AiFindings] (
        [Id] uniqueidentifier NOT NULL,
        [DomainId] uniqueidentifier NOT NULL,
        [Key] nvarchar(200) NOT NULL,
        [Title] nvarchar(500) NOT NULL,
        [Description] nvarchar(max) NOT NULL,
        [Evidence] nvarchar(max) NOT NULL,
        [Source] nvarchar(64) NOT NULL,
        [ObjectGuid] uniqueidentifier NULL,
        [Severity] int NOT NULL,
        [Status] int NOT NULL,
        [DetectedAtUtc] datetimeoffset NOT NULL,
        [AssessedAtUtc] datetimeoffset NOT NULL,
        [AssessedScanId] uniqueidentifier NOT NULL,
        [AssessmentNote] nvarchar(max) NULL,
        CONSTRAINT [PK_AiFindings] PRIMARY KEY ([Id]),
        CONSTRAINT [FK_AiFindings_Domains_DomainId] FOREIGN KEY ([DomainId]) REFERENCES [Domains] ([Id]) ON DELETE NO ACTION
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203093456_AiFindingAssessments'
)
BEGIN
    CREATE UNIQUE INDEX [IX_AiFindings_DomainId_Key] ON [AiFindings] ([DomainId], [Key]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203093456_AiFindingAssessments'
)
BEGIN
    CREATE INDEX [IX_AiFindings_DomainId_Status] ON [AiFindings] ([DomainId], [Status]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261203093456_AiFindingAssessments'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261203093456_AiFindingAssessments', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261204080000_FrameworkSelections'
)
BEGIN
    CREATE TABLE [FrameworkSelections] (
        [Id] nvarchar(64) NOT NULL,
        [Enabled] bit NOT NULL,
        [UpdatedAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_FrameworkSelections] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261204080000_FrameworkSelections'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261204080000_FrameworkSelections', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261204120000_Webhooks'
)
BEGIN
    ALTER TABLE [EmailDeliveries] ADD [WebhookId] uniqueidentifier NULL;
    ALTER TABLE [SmtpSettings] ADD [AlertWebhookId] uniqueidentifier NULL;
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261204120000_Webhooks'
)
BEGIN
    CREATE TABLE [WebhookEndpoints] (
        [Id] uniqueidentifier NOT NULL,
        [Kind] nvarchar(32) NOT NULL,
        [Name] nvarchar(100) NOT NULL,
        [Enabled] bit NOT NULL,
        [Url] nvarchar(2000) NOT NULL,
        [Target] nvarchar(200) NOT NULL,
        [Sender] nvarchar(200) NOT NULL,
        [ProtectedSecret] nvarchar(max) NULL,
        [HasSecret] bit NOT NULL,
        [UpdatedAtUtc] datetimeoffset NOT NULL,
        CONSTRAINT [PK_WebhookEndpoints] PRIMARY KEY ([Id])
    );
    CREATE UNIQUE INDEX [IX_WebhookEndpoints_Name] ON [WebhookEndpoints] ([Name]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261204120000_Webhooks'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261204120000_Webhooks', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261204130000_FrameworkControls'
)
BEGIN
    CREATE TABLE [FrameworkControls] (
        [Id] uniqueidentifier NOT NULL,
        [FrameworkId] nvarchar(64) NOT NULL,
        [ControlId] nvarchar(64) NOT NULL,
        [Title] nvarchar(300) NOT NULL,
        [Profile] nvarchar(16) NOT NULL,
        [EvidenceKey] nvarchar(300) NOT NULL,
        [Operator] nvarchar(16) NOT NULL,
        [Expected] nvarchar(500) NOT NULL,
        [Severity] nvarchar(16) NOT NULL,
        [Source] nvarchar(16) NOT NULL,
        CONSTRAINT [PK_FrameworkControls] PRIMARY KEY ([Id])
    );
    CREATE UNIQUE INDEX [IX_FrameworkControls_FrameworkId_ControlId] ON [FrameworkControls] ([FrameworkId], [ControlId]);
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261204130000_FrameworkControls'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261204130000_FrameworkControls', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261205090000_ScanSettings'
)
BEGIN
    CREATE TABLE [ScanSettings] (
        [Id] int NOT NULL,
        [ExtendedChecks] bit NOT NULL,
        [ScopeJson] nvarchar(max) NULL,
        [WorkerIdentity] nvarchar(256) NULL,
        [WorkerIdentityAtUtc] datetimeoffset NULL,
        CONSTRAINT [PK_ScanSettings] PRIMARY KEY ([Id])
    );
END;

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261205090000_ScanSettings'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261205090000_ScanSettings', N'10.0.15');
END;

COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261205220000_SetupWizard'
)
BEGIN
    ALTER TABLE [ScanSettings] ADD [SetupCompleted] bit NOT NULL DEFAULT CAST(0 AS bit);
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261205220000_SetupWizard', N'10.0.15');
END;
COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (SELECT * FROM [__EFMigrationsHistory] WHERE [MigrationId] = N'20261205230000_ToolInstallRequests')
BEGIN
    CREATE TABLE [ToolInstallRequests] (
        [Tool] nvarchar(32) NOT NULL PRIMARY KEY,
        [Status] nvarchar(32) NOT NULL,
        [RequestedBy] nvarchar(256) NOT NULL,
        [RequestedAtUtc] datetimeoffset NOT NULL,
        [CompletedAtUtc] datetimeoffset NULL,
        [Result] nvarchar(2000) NULL
    );
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261205230000_ToolInstallRequests', N'10.0.15');
END;
COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (SELECT * FROM [__EFMigrationsHistory] WHERE [MigrationId] = N'20261206000000_ScanExtendedUsage')
BEGIN
    ALTER TABLE [ScanHistory] ADD [ExtendedChecksUsed] bit NULL;
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261206000000_ScanExtendedUsage', N'10.0.15');
END;
COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (SELECT * FROM [__EFMigrationsHistory] WHERE [MigrationId] = N'20261206000100_NmapScans')
BEGIN
    CREATE TABLE [NmapScans] (
        [Id] uniqueidentifier NOT NULL PRIMARY KEY,
        [DomainId] uniqueidentifier NOT NULL,
        [ComputerId] uniqueidentifier NOT NULL,
        [HostName] nvarchar(253) NOT NULL,
        [Status] nvarchar(32) NOT NULL,
        [QueuedAtUtc] datetimeoffset NOT NULL,
        [StartedAtUtc] datetimeoffset NULL,
        [CompletedAtUtc] datetimeoffset NULL,
        [Result] nvarchar(max) NULL,
        [Error] nvarchar(2000) NULL
    );
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261206000100_NmapScans', N'10.0.15');
END;
COMMIT;
GO

BEGIN TRANSACTION;
IF NOT EXISTS (SELECT * FROM [__EFMigrationsHistory] WHERE [MigrationId] = N'20261206000200_AutomatedQuestions')
BEGIN
    CREATE TABLE [AutomatedQuestions] (
        [Id] uniqueidentifier NOT NULL PRIMARY KEY,
        [DomainId] uniqueidentifier NOT NULL,
        [Question] nvarchar(500) NOT NULL,
        [WebhookId] uniqueidentifier NOT NULL,
        [IntervalMinutes] int NOT NULL,
        [Enabled] bit NOT NULL,
        [Running] bit NOT NULL,
        [NextRunAtUtc] datetimeoffset NOT NULL,
        [LastRunAtUtc] datetimeoffset NULL,
        [LastError] nvarchar(2000) NULL
    );
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261206000200_AutomatedQuestions', N'10.0.15');
END;
COMMIT;
GO
