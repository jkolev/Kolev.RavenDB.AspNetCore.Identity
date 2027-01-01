using Raven.Client.Documents.Session;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

internal static class SessionExtensions
{
    /// <summary>
    /// Loads a document, even one the session has recorded as missing, without making the session record it as
    /// missing when it doesn't exist.
    /// </summary>
    /// <remarks>
    /// A plain load of a missing ID records it, and later loads and existence checks in that session return null or
    /// false without asking the server. The stores create documents through their own sessions, so a lookup before a
    /// create (as <c>RoleValidator</c> does) would hide the new document from the rest of the request. An ID this
    /// session already recorded as missing is read through a short-lived session instead, so the document it returns
    /// isn't tracked by this one. Costs one extra existence check the first time an existing document is loaded.
    /// </remarks>
    public static async Task<T?> LoadIfExistsAsync<T>(this IAsyncDocumentSession session, string id,
        CancellationToken cancellationToken)
        where T : class
    {
        if (session.Advanced.IsLoaded(id))
        {
            if (!IsRecordedAsMissing(session, id))
            {
                return await session.LoadAsync<T>(id, cancellationToken);
            }

            var database = (session as InMemoryDocumentSessionOperations)?.DatabaseName ??
                session.Advanced.DocumentStore.Database;
            using var fresh = session.Advanced.DocumentStore.OpenAsyncSession(database);
            return await fresh.LoadAsync<T>(id, cancellationToken);
        }

        if (!await session.Advanced.ExistsAsync(id, cancellationToken))
        {
            return null;
        }

        return await session.LoadAsync<T>(id, cancellationToken);
    }

    /// <summary>True if the session answers for <paramref name="id"/> from its record of missing IDs.</summary>
    /// <remarks>Such an ID is tracked with no entity; a document loaded or deleted in the session has one.</remarks>
    private static bool IsRecordedAsMissing(IAsyncDocumentSession session, string id) =>
        session.Advanced.GetTrackedEntities()
            .Any(e => string.Equals(e.Key, id, StringComparison.OrdinalIgnoreCase) && e.Value.Entity == null);
}
