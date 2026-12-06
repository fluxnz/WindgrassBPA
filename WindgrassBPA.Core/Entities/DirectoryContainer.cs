using System.Security.Cryptography;
using System.Text;

namespace WindgrassBPA.Core.Entities;

public static class DirectoryContainer
{
    public static string? ParentOf(string distinguishedName)
    {
        var backslashes = 0;
        for (var i = 0; i < distinguishedName.Length; i++)
        {
            var character = distinguishedName[i];
            if (character == ',' && backslashes % 2 == 0)
                return i + 1 < distinguishedName.Length ? distinguishedName[(i + 1)..] : null;
            backslashes = character == '\\' ? backslashes + 1 : 0;
        }
        return null;
    }

    public static string? Hash(string? container) => container is null ? null :
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(container.ToUpperInvariant())));
}
