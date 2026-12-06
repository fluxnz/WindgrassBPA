namespace WindgrassBPA.Core.Entities;

public sealed class SmtpSettings
{
    public int Id { get; set; }
    public required string Host { get; set; }
    public int Port { get; set; }
    public bool UseTls { get; set; }
    public required string FromAddress { get; set; }
    public required string Recipients { get; set; }
    public string? UserName { get; set; }
    public string? ProtectedPassword { get; set; }
    public string LockedAccounts { get; set; } = "";
    public string SensitiveGroups { get; set; } = "";
    public Guid? AlertWebhookId { get; set; }
}
