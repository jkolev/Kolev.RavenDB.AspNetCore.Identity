using Raven.Client;
using Raven.Client.Documents;
using Raven.Client.Documents.Session;
using Sparrow.Json;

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
    /// isn't tracked by this one.
    /// <para>
    /// A document from another collection (see <see cref="InCollectionOf{T}"/>) is returned as null and never tracked by
    /// this session, so an ID from a request (such as a role's or an order's) can't make a later save of this session
    /// write it back in <typeparamref name="T"/>'s shape. So the first load of an ID reads it through a short-lived
    /// session first, in place of the existence check; the second read is answered from the HTTP cache.
    /// </para>
    /// </remarks>
    public static async Task<T?> LoadIfExistsAsync<T>(this IAsyncDocumentSession session, string id,
        CancellationToken cancellationToken)
        where T : class
    {
        var database = (session as InMemoryDocumentSessionOperations)?.DatabaseName ??
            session.Advanced.DocumentStore.Database;
        if (session.Advanced.IsLoaded(id))
        {
            if (IsRecordedAsMissing(session, id))
            {
                using var fresh = session.Advanced.DocumentStore.OpenAsyncSession(database);
                return fresh.InCollectionOf(await fresh.LoadAsync<T>(id, cancellationToken));
            }

            if (TrackedEntity(session, id) is { } tracked)
            {
                // Tracked as another type (loaded by the app, say) would throw on a typed load.
                return tracked is T entity ? session.InCollectionOf(entity) : null;
            }

            // Held only as an include of another load: loaded, but not tracked until it's loaded itself. Check its
            // collection like a document the session hasn't seen.
        }

        // Read the raw document through a short-lived session, so a missing or foreign one is never tracked here.
        using (var probe = session.Advanced.DocumentStore.OpenAsyncSession(database))
        {
            var raw = await probe.LoadAsync<BlittableJsonReaderObject>(id, cancellationToken);
            if (raw == null || !IsInCollectionOf<T>(probe, raw))
            {
                return null;
            }
        }

        return session.InCollectionOf(await session.LoadAsync<T>(id, cancellationToken));
    }

    /// <summary>
    /// Loads <paramref name="ids"/> through a short-lived session: the documents in <typeparamref name="T"/>'s
    /// collection, and the IDs whose document exists in another collection.
    /// </summary>
    /// <remarks>
    /// The documents are read raw first, so one of another shape (another app type's) is never converted to
    /// <typeparamref name="T"/>. A reservation owned by such a document belongs to another type sharing the database
    /// (two user types, say), so callers treat it as held rather than stale.
    /// </remarks>
    public static async Task<(Dictionary<string, T> Owners, HashSet<string> Foreign)> LoadOwnersAsync<T>(
        IDocumentStore store, string database, IEnumerable<string> ids, CancellationToken cancellationToken)
        where T : class
    {
        var idArray = ids.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var foreign = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ownIds = new List<string>();
        using (var probe = store.OpenAsyncSession(database))
        {
            var raw = await probe.LoadAsync<BlittableJsonReaderObject>(idArray, cancellationToken);
            foreach (var (id, document) in raw)
            {
                if (document == null)
                {
                    continue;
                }

                if (IsInCollectionOf<T>(probe, document))
                {
                    ownIds.Add(id);
                }
                else
                {
                    foreign.Add(id);
                }
            }
        }

        if (ownIds.Count == 0)
        {
            return (new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase), foreign);
        }

        using var session = store.OpenAsyncSession(database);
        return (session.OnlyInCollectionOf(await session.LoadAsync<T>(ownIds, cancellationToken)), foreign);
    }

    /// <summary>Evicts whatever entity the session tracks for <paramref name="id"/>, whatever its type.</summary>
    public static void EvictTracked(this IAsyncDocumentSession session, string id)
    {
        if (TrackedEntity(session, id) is { } tracked)
        {
            session.Advanced.Evict(tracked);
        }
    }

    private static object? TrackedEntity(IAsyncDocumentSession session, string id) =>
        session.Advanced.GetTrackedEntities()
            .FirstOrDefault(e => string.Equals(e.Key, id, StringComparison.OrdinalIgnoreCase)).Value?.Entity;

    private static bool IsInCollectionOf<T>(IAsyncDocumentSession session, object entity)
    {
        var expected = session.Advanced.DocumentStore.Conventions.GetCollectionName(typeof(T));
        var metadata = session.Advanced.GetMetadataFor(entity);
        return metadata.TryGetValue(Constants.Documents.Metadata.Collection, out var collection) &&
               string.Equals(collection?.ToString(), expected, StringComparison.OrdinalIgnoreCase);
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
        return entity != null && IsInCollectionOf<T>(session, entity) ? entity : null;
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
