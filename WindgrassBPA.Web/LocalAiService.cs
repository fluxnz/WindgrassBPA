using System.Net.Http.Json;
using System.Text.RegularExpressions;

namespace WindgrassBPA.Web;

public sealed partial class LocalAiService(HttpClient client)
{
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex ModelPattern();

    public async Task<string> AskAsync(string model, string prompt, CancellationToken cancellationToken = default)
    {
        model = model.Trim();
        prompt = prompt.Trim();
        if (!ModelPattern().IsMatch(model) || prompt.Length is 0 or > 4000)
        {
            throw new ArgumentException("Enter a valid local model name and a question of up to 4,000 characters.");
        }

        using var response = await client.PostAsJsonAsync("api/generate", new
        {
            model,
            prompt,
            stream = false,
            system = "Give advisory answers only. Do not claim to have inspected directory data. Never claim to execute changes."
        }, cancellationToken);
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync<OllamaResponse>(cancellationToken);
        return !string.IsNullOrWhiteSpace(result?.Response)
            ? result.Response
            : throw new InvalidOperationException("The local AI model returned an empty response.");
    }

    private sealed record OllamaResponse(string? Response);
}
