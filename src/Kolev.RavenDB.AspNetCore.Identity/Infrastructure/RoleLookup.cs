using Raven.Client.Documents;
using Raven.Client.Documents.Operations.CompareExchange;
using Kolev.RavenDB.AspNetCore.Identity.Models;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

internal static class RoleLookup
{
    /// <summary>Reads a role name's reservation: the role's ID, or null if no role has that name.</summary>
    /// <remarks>Compare/exchange values are consistent across the cluster, unlike an index.</remarks>
    public static async Task<string?> FindRoleIdAsync(IDocumentStore store, string database,
        string normalizedRoleName, CancellationToken cancellationToken)
    {
        var reservation = await store.Operations.ForDatabase(database).SendAsync(
            new GetCompareExchangeValueOperation<string>(
                Conventions.RoleNameCompareExchangeKeyFor(normalizedRoleName)),
            token: cancellationToken);
        return string.IsNullOrEmpty(reservation?.Value) ? null : reservation.Value;
    }

    /// <summary>
    /// True if <paramref name="role"/> still has <paramref name="normalizedRoleName"/>, compared as reservation keys.
    /// </summary>
    /// <remarks>
    /// A reservation can be stale if a role was renamed outside the store (through a regular session or the Studio);
    /// the role document is what counts.
    /// </remarks>
    public static bool HasName(RavenIdentityRole role, string normalizedRoleName) =>
        KeyOf(role) is { } key &&
        string.Equals(key, Conventions.RoleNameCompareExchangeKeyFor(normalizedRoleName), StringComparison.Ordinal);

    /// <summary>The name reservation key for <paramref name="role"/>'s current name, or null if it has none.</summary>
    public static string? KeyOf(RavenIdentityRole role)
    {
        var name = string.IsNullOrWhiteSpace(role.NormalizedName) ? role.Name : role.NormalizedName;
        return string.IsNullOrWhiteSpace(name) ? null : Conventions.RoleNameCompareExchangeKeyFor(name);
    }
}
