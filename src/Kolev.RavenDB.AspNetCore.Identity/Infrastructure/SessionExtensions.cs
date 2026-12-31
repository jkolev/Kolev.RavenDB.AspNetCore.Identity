using Raven.Client.Documents.Session;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

internal static class SessionExtensions
{
    /// <summary>Loads a document without making the session remember its ID as missing when it doesn't exist.</summary>
    /// <remarks>
    /// A plain load of a missing ID records it, and later loads in that session return null without asking the
    /// server. The stores create documents through their own sessions, so a lookup before a create (as
    /// <c>RoleValidator</c> does) would hide the new document from the rest of the request. Costs one extra
    /// existence check the first time an existing document is loaded.
    /// </remarks>
    public static async Task<T?> LoadIfExistsAsync<T>(this IAsyncDocumentSession session, string id,
        CancellationToken cancellationToken)
        where T : class
    {
        if (!session.Advanced.IsLoaded(id) && !await session.Advanced.ExistsAsync(id, cancellationToken))
        {
            return null;
        }

        return await session.LoadAsync<T>(id, cancellationToken);
    }
}
