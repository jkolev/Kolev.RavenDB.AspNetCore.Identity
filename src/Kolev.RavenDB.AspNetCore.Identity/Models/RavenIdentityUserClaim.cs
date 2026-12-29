using System.Security.Claims;

namespace Kolev.RavenDB.AspNetCore.Identity.Models;

/// <summary>A claim stored on a <see cref="RavenIdentityUser"/>.</summary>
/// <remarks>
/// <see cref="Claim"/> can't be deserialized, so only type and value are stored (as in EF Core Identity).
/// Documents with the old <c>List&lt;Claim&gt;</c> shape still load.
/// </remarks>
public class RavenIdentityUserClaim
{
    public string Type { get; set; } = string.Empty;

    public string Value { get; set; } = string.Empty;

    public static RavenIdentityUserClaim FromClaim(Claim claim) => new() { Type = claim.Type, Value = claim.Value };

    public Claim ToClaim() => new(Type, Value);

    /// <summary>Same type and value (ordinal).</summary>
    public bool Matches(Claim claim) =>
        string.Equals(Type, claim.Type, StringComparison.Ordinal) &&
        string.Equals(Value, claim.Value, StringComparison.Ordinal);
}
