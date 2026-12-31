using System.Security.Claims;

namespace Kolev.RavenDB.AspNetCore.Identity.Models;

/// <summary>A claim stored on a <see cref="RavenIdentityRole"/>.</summary>
/// <remarks>Only type and value are stored, as for user claims and in EF Core Identity.</remarks>
public class RavenIdentityRoleClaim
{
    public string Type { get; set; } = string.Empty;

    public string Value { get; set; } = string.Empty;

    public static RavenIdentityRoleClaim FromClaim(Claim claim) => new() { Type = claim.Type, Value = claim.Value };

    public Claim ToClaim() => new(Type, Value);

    /// <summary>Same type and value (ordinal).</summary>
    public bool Matches(Claim claim) =>
        string.Equals(Type, claim.Type, StringComparison.Ordinal) &&
        string.Equals(Value, claim.Value, StringComparison.Ordinal);
}
