using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

/// <summary>
/// Options for initializing RavenDB.Identity.
/// </summary>
public class RavenDbIdentityOptions
{
    /// <summary>
    /// Whether to use static indexes, defaults to false.
    /// </summary>
    /// <remarks>
    /// Indexes need to be deployed to server in order for static index queries to work.
    /// </remarks>
    public bool UseStaticIndexes { get; set; }

    /// <summary>No effect: <see cref="RavenUserStore{TUser}"/> always commits user writes immediately.</summary>
    [Obsolete("No effect: user writes are committed immediately in a cluster-wide transaction.")]
    public bool AutoSaveChanges { get; set; }
}