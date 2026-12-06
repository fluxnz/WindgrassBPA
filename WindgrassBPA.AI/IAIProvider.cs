namespace WindgrassBPA.AI;

public interface IAIProvider
{
    string Name { get; }

    Task<string> GenerateResponseAsync(AIRequest request, CancellationToken cancellationToken);
}
