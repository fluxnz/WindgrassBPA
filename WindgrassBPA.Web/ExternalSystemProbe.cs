namespace WindgrassBPA.Web;

public sealed class ExternalSystemProbe(HttpClient client)
{
    public async Task<int> TestAsync(string address, CancellationToken cancellationToken = default)
    {
        var uri = ExternalSystemService.ValidateAddress(address);
        using var request = new HttpRequestMessage(HttpMethod.Head, uri);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        return (int)response.StatusCode;
    }
}
