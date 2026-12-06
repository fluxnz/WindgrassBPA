using System.Text.Json;
using System.Text.RegularExpressions;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public static class AiFindingAssessment
{
    public const string Instructions =
        "The section insights below were just produced by AI analysis of each area of this Active Directory environment. " +
        "Combine them into the key findings that should be resolved, each with the change you propose. " +
        "Use ONLY those section insights as evidence; do not invent issues. " +
        "Return ONLY a JSON object with a markdown string 'summary' and an array 'findings'. " +
        "The summary uses the heading Open Findings. Each finding has: key (short stable lowercase-hyphenated identifier), " +
        "title, description (the proposed change and why), severity (Informational, Low, Medium, High or Critical), " +
        "evidence (quote or paraphrase the section insight), and source (the section name the issue came from). " +
        "List only issues that the section insights currently report. " +
        "When an issue matches a previous finding, reuse its exact key, so that issues the insights no longer report can be marked resolved. " +
        "If the insights report no issues, return an empty findings array.";

    public static async Task<string> ApplyAsync(WindgrassBPADbContext database, ScanHistory scan, string answer,
        IReadOnlySet<string> currentSections, CancellationToken token)
    {
        var result = Parse(answer);
        var existing = await database.AiFindings.Where(item => item.DomainId == scan.DomainId).ToListAsync(token);
        var byKey = existing.ToDictionary(item => item.Key, StringComparer.OrdinalIgnoreCase);
        var byTitle = existing.GroupBy(item => Normalize(item.Title)).ToDictionary(g => g.Key, g => g.First());
        var sections = AiInsightProcessor.Sections.Where(name => name is not ("Findings" or "Dashboard")).ToArray();
        var reported = new HashSet<Guid>();

        foreach (var item in result.Findings!)
        {
            if (item is null || string.IsNullOrWhiteSpace(item.Title)) continue;
            var title = Truncate(item.Title.Trim(), 500);
            var key = Slug(item.Key) ?? Slug(title);
            if (key is null) continue;
            var finding = byKey.GetValueOrDefault(key) ?? byTitle.GetValueOrDefault(Normalize(title));
            if (finding is null)
            {
                finding = new AiFinding { DomainId = scan.DomainId, Key = key, Source = ResolveSource(item.Source, sections),
                    Title = title, Description = "", Evidence = "" };
                database.AiFindings.Add(finding);
                byKey[key] = finding;
            }
            else if (reported.Contains(finding.Id)) continue;
            reported.Add(finding.Id);
            finding.Title = title;
            finding.Description = string.IsNullOrWhiteSpace(item.Description) ? title : item.Description.Trim();
            finding.Evidence = string.IsNullOrWhiteSpace(item.Evidence) ? "See the section insight." : item.Evidence.Trim();
            finding.Source = ResolveSource(item.Source, sections);
            finding.Severity = Enum.TryParse<FindingSeverity>(item.Severity, true, out var severity) && Enum.IsDefined(severity)
                ? severity : FindingSeverity.Medium;
            finding.Status = FindingStatus.Open;
            finding.AssessedAtUtc = DateTimeOffset.UtcNow;
            finding.AssessedScanId = scan.Id;
            finding.AssessmentNote = null;
        }

        // A finding is resolved when its section's current insight no longer reports it.
        foreach (var finding in existing.Where(item => !reported.Contains(item.Id) && item.Status == FindingStatus.Open))
        {
            finding.AssessedAtUtc = DateTimeOffset.UtcNow;
            finding.AssessedScanId = scan.Id;
            if (currentSections.Contains(finding.Source))
            {
                finding.Status = FindingStatus.Resolved;
                finding.AssessmentNote = $"No longer reported by the {finding.Source} insight.";
            }
            else finding.AssessmentNote = $"The {finding.Source} insight was unavailable, so this status is unchanged.";
        }
        return result.Summary!;
    }

    // Tolerant of reasoning text, code fences and prose around the JSON object.
    private static Assessment Parse(string answer)
    {
        var text = Regex.Replace(answer, @"(?is)<think>.*?</think>", "").Trim();
        text = Regex.Replace(text, @"(?s)```(?:json)?\s*(.*?)```", "$1").Trim();
        string? json = null;
        for (var start = text.IndexOf('{'); start >= 0 && json is null; start = text.IndexOf('{', start + 1))
        {
            var end = MatchingBrace(text, start);
            if (end > start && text[start..(end + 1)].Contains("\"findings\"", StringComparison.OrdinalIgnoreCase))
                json = text[start..(end + 1)];
        }
        if (json is null && text.StartsWith('{') && text.Contains("\"findings\"", StringComparison.OrdinalIgnoreCase))
            json = text;
        if (json is null)
            throw new InvalidOperationException("The model did not return a JSON findings object. Response began: " + Truncate(text, 200));
        try
        {
            var parsed = JsonSerializer.Deserialize<Assessment>(json, new JsonSerializerOptions
                { PropertyNameCaseInsensitive = true, AllowTrailingCommas = true, ReadCommentHandling = JsonCommentHandling.Skip });
            if (parsed?.Findings is null)
                throw new InvalidOperationException("The model's JSON has no findings array.");
            return parsed with { Summary = string.IsNullOrWhiteSpace(parsed.Summary)
                ? $"## Open Findings\n\n{parsed.Findings.Count} finding(s) identified from the section insights." : parsed.Summary };
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException("The model's findings JSON is malformed or incomplete; no findings were changed. " + ex.Message, ex);
        }
    }

    private static int MatchingBrace(string text, int start)
    {
        int depth = 0; var inString = false;
        for (var i = start; i < text.Length; i++)
        {
            var c = text[i];
            if (inString) { if (c == '\\') i++; else if (c == '"') inString = false; continue; }
            if (c == '"') inString = true;
            else if (c == '{') depth++;
            else if (c == '}' && --depth == 0) return i;
        }
        return -1;
    }

    private static string ResolveSource(string? source, string[] sections)
    {
        var wanted = Normalize(source ?? "");
        return sections.FirstOrDefault(name => Normalize(name) == wanted) ?? "General";
    }

    private static string Normalize(string value) => Regex.Replace(value.ToLowerInvariant(), @"[^a-z0-9]", "");

    private static string? Slug(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var slug = Regex.Replace(value.ToLowerInvariant(), @"[^a-z0-9]+", "-").Trim('-');
        return slug.Length == 0 ? null : Truncate(slug, 200);
    }

    private static string Truncate(string value, int length) => value.Length <= length ? value : value[..length];

    private sealed record Assessment(string? Summary, List<AssessmentItem?>? Findings);
    private sealed record AssessmentItem(string? Key, string? Title, string? Description, string? Severity,
        string? Evidence, string? Source);
}
