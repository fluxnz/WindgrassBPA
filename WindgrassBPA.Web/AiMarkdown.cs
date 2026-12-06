using Ganss.Xss;
using Markdig;

namespace WindgrassBPA.Web;

public static class AiMarkdown
{
    private static readonly MarkdownPipeline Pipeline = new MarkdownPipelineBuilder()
        .DisableHtml().UsePipeTables().UseSoftlineBreakAsHardlineBreak().Build();

    public static string Render(string text)
    {
        var sanitizer = new HtmlSanitizer();
        sanitizer.AllowedTags.Remove("img");
        sanitizer.AllowedTags.Remove("a");
        sanitizer.AllowedAttributes.Clear();
        return sanitizer.Sanitize(Markdown.ToHtml(text, Pipeline));
    }
}
