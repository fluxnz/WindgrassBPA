namespace WindgrassBPA.Web;

public sealed class AskAiNavigationState
{
    private string? question;
    public event Action? Changed;

    public void Submit(string value)
    {
        question = value;
        Changed?.Invoke();
    }

    public string? Take()
    {
        var value = question;
        question = null;
        return value;
    }
}
