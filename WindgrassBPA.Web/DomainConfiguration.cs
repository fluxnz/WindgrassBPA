namespace WindgrassBPA.Web;

public sealed class DomainConfiguration
{
    private readonly Func<string?> getDomain;

    public DomainConfiguration(MachineDomainJoinStatus status) : this(status.GetDomainName) { }

    public DomainConfiguration(Func<string?> getDomain) => this.getDomain = getDomain;

    public Task<string?> GetAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(getDomain());
    }
}
