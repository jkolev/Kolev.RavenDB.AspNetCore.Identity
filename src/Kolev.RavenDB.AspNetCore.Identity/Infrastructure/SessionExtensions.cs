using Raven.Client;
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
    /// A document from another collection is returned as null (see <see cref="InCollectionOf{T}"/>).
    /// </remarks>
    public static async Task<T?> LoadIfExistsAsync<T>(this IAsyncDocumentSession session, string id,
        CancellationToken cancellationToken)
        where T : class
    {
        if (session.Advanced.IsLoaded(id))
        {
            if (!IsRecordedAsMissing(session, id))
            {
                return session.InCollectionOf(await session.LoadAsync<T>(id, cancellationToken));
            }

            var database = (session as InMemoryDocumentSessionOperations)?.DatabaseName ??
                session.Advanced.DocumentStore.Database;
            using var fresh = session.Advanced.DocumentStore.OpenAsyncSession(database);
            return fresh.InCollectionOf(await fresh.LoadAsync<T>(id, cancellationToken));
        }

        if (!await session.Advanced.ExistsAsync(id, cancellationToken))
        {
            return null;
        }

        return session.InCollectionOf(await session.LoadAsync<T>(id, cancellationToken));
    }

    /// <summary>
    /// Returns <paramref name="entity"/> if its document is in <typeparamref name="T"/>'s collection (by the store's
    /// conventions), else null.
    /// </summary>
    /// <remarks>
    /// RavenDB loads any document by ID, whatever its collection, so without this a user's ID passed as a role ID
    /// would load the user as a role, and deleting that "role" would delete the user.
    /// </remarks>
    public static T? InCollectionOf<T>(this IAsyncDocumentSession session, T? entity)
        where T : class
    {
        if (entity == null)
        {
            return null;
        }

        var expected = session.Advanced.DocumentStore.Conventions.GetCollectionName(typeof(T));
        var metadata = session.Advanced.GetMetadataFor(entity);
        return metadata.TryGetValue(Constants.Documents.Metadata.Collection, out var collection) &&
               string.Equals(collection?.ToString(), expected, StringComparison.OrdinalIgnoreCase)
            ? entity
            : null;
    }

    /// <summary>Like <see cref="InCollectionOf{T}"/> for the results of a batch load, dropping the others.</summary>
    public static Dictionary<string, T> OnlyInCollectionOf<T>(this IAsyncDocumentSession session,
        Dictionary<string, T> loaded)
        where T : class =>
        loaded.Where(p => session.InCollectionOf(p.Value) != null)
            .ToDictionary(p => p.Key, p => p.Value, StringComparer.OrdinalIgnoreCase);

    /// <summary>True if the session answers for <paramref name="id"/> from its record of missing IDs.</summary>
    /// <remarks>Such an ID is tracked with no entity; a document loaded or deleted in the session has one.</remarks>
    private static bool IsRecordedAsMissing(IAsyncDocumentSession session, string id) =>
        session.Advanced.GetTrackedEntities()
            .Any(e => string.Equals(e.Key, id, StringComparison.OrdinalIgnoreCase) && e.Value.Entity == null);
}
