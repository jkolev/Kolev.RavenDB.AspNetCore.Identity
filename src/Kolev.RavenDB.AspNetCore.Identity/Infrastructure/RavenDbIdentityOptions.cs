using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

/// <summary>
/// Options for initializing RavenDB.Identity.
/// </summary>
public class RavenDbIdentityOptions
{
    /// <summary>No effect: the stores look users up through compare/exchange values, loads and auto-indexes.</summary>
    [Obsolete("No effect: the stores never query static indexes.")]
    public bool UseStaticIndexes { get; set; }

    /// <summary>No effect: <see cref="RavenUserStore{TUser}"/> always commits user writes immediately.</summary>
    [Obsolete("No effect: user writes are committed immediately in a cluster-wide transaction.")]
    public bool AutoSaveChanges { get; set; }
}