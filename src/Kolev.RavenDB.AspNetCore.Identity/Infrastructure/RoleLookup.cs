using Raven.Client.Documents;
using Raven.Client.Documents.Operations.CompareExchange;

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
}
