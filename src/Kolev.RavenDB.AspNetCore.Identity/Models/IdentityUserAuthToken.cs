namespace Kolev.RavenDB.AspNetCore.Identity.Models;

/// <summary>An authentication token stored on a <see cref="RavenIdentityUser"/>, such as an external access token.</summary>
/// <remarks>Identified by <see cref="LoginProvider"/> and <see cref="Name"/>; the value is stored in plain text.</remarks>
public class IdentityUserAuthToken
{
    /// <summary>The ID of the user the token belongs to, or empty if it was set before the user was created.</summary>
    public string UserId { get; set; } = string.Empty;

    /// <summary>The provider the token came from, such as <c>Google</c>.</summary>
    public string LoginProvider { get; set; } = string.Empty;

    /// <summary>The name of the token, such as <c>access_token</c>.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The value of the token. Null if it was set to null.</summary>
    public string? Value { get; set; }
}
