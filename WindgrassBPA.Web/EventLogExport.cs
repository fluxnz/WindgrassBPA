using System.Text.Json;
using WindgrassBPA.Core.Entities;

namespace WindgrassBPA.Web;

public static class EventLogExport
{
    public static byte[] Serialize(EventLogRun run)
    {
        using var controllers = JsonDocument.Parse(run.ControllersJson);
        using var events = run.ResultsJson is null ? null : JsonDocument.Parse(run.ResultsJson);
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            run.Id,
            run.ReportName,
            run.Status,
            Controllers = controllers.RootElement,
            run.LogName,
            run.EventIds,
            run.Timeframe,
            run.QueuedAtUtc,
            run.StartedAtUtc,
            run.CompletedAtUtc,
            run.FromUtc,
            run.Error,
            run.AiInsight,
            run.AiError,
            Events = events?.RootElement
        });
    }
}
