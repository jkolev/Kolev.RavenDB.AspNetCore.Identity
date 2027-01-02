using System.Runtime.Serialization;

namespace Kolev.RavenDB.AspNetCore.Identity.Models;

/// <summary>A role stored as a RavenDB document. Extend it with your own properties.</summary>
/// <remarks>
/// The document ID comes from your RavenDB conventions. Names are unique through a <c>roles/{name}</c>
/// compare/exchange reservation (see <see cref="Infrastructure.Conventions.RoleNameCompareExchangeKeyFor"/>),
/// and users hold the role's ID, so a role can be renamed.
/// </remarks>
public class RavenIdentityRole
{
    /// <summary>The document ID, set when the role is created.</summary>
    public virtual string? Id { get; set; }

    /// <summary>The display name, such as <c>Admin</c>.</summary>
    public virtual string? Name { get; set; }

    /// <summary>The normalized name Identity looks roles up by, such as <c>ADMIN</c>.</summary>
    public virtual string? NormalizedName { get; set; }

    /// <summary>Changes on every save; a save with an older value fails with ConcurrencyFailure.</summary>
    public virtual string? ConcurrencyStamp { get; set; }

    /// <summary>
    /// The role's claims, added to the principal of every member at sign-in. Saved with the role, so call
    /// <c>RoleManager.AddClaimAsync</c> or <c>RemoveClaimAsync</c>, which save it for you.
    /// </summary>
    /// <remarks>Null for a document saved with <c>"Claims": null</c> reads as an empty list.</remarks>
    public virtual List<RavenIdentityRoleClaim> Claims { get; set => field = value ?? []; } = [];

    /// <summary>Drops null claims from a document saved with them (outside the store, say).</summary>
    [OnDeserialized]
    private void RemoveNullEntries(StreamingContext context) => Claims.RemoveAll(c => c == null);
}
