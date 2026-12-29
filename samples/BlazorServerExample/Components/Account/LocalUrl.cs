namespace BlazorServerExample.Components.Account;

/// <summary>Prevents open redirects through user-supplied URLs such as <c>?ReturnUrl=</c>.</summary>
public static class LocalUrl
{
    /// <summary>
    /// Returns <paramref name="url"/> if it's local, otherwise <c>"/"</c>. Strips a leading <c>~</c>, which
    /// NavigationManager doesn't understand.
    /// </summary>
    public static string OrRoot(string? url) => !IsLocal(url) ? "/" : url![0] == '~' ? url[1..] : url;

    /// <summary>Same rules as ASP.NET Core's <c>Url.IsLocalUrl</c>.</summary>
    public static bool IsLocal(string? url)
    {
        if (string.IsNullOrEmpty(url))
        {
            return false;
        }

        // "/path", but not "//host" or "/\host" (browsers treat both as another host)
        if (url[0] == '/')
        {
            return url.Length == 1 || (url[1] != '/' && url[1] != '\\' && !HasControlCharacter(url.AsSpan(1)));
        }

        // "~/" or "~/path", but not "~//host" or "~/\host"
        if (url.Length > 1 && url[0] == '~' && url[1] == '/')
        {
            return url.Length == 2 || (url[2] != '/' && url[2] != '\\' && !HasControlCharacter(url.AsSpan(2)));
        }

        return false;
    }

    private static bool HasControlCharacter(ReadOnlySpan<char> value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }
}
