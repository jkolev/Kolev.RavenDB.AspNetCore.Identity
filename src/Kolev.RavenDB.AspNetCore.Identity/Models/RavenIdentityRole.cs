namespace Kolev.RavenDB.AspNetCore.Identity.Models;

/// <summary>A role stored as a RavenDB document. Extend it with your own properties.</summary>
/// <remarks>
/// The document ID comes from the normalized name (see
/// <see cref="Infrastructure.Conventions.RoleIdFor{TRole}"/>), which keeps names unique and makes lookups by name
/// a direct load. Because of that, a role's normalized name can't change after it is created.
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
}
