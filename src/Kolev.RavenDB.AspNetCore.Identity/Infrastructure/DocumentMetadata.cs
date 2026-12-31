using Raven.Client;
using Raven.Client.Documents.Session;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

/// <summary>Carries a document's own metadata (such as <c>@expires</c> or custom keys) across a replacing save.</summary>
internal static class DocumentMetadata
{
    /// <summary>Metadata the client or server sets on every save.</summary>
    private static readonly HashSet<string> ServerManagedKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        Constants.Documents.Metadata.Id,
        Constants.Documents.Metadata.ChangeVector,
        Constants.Documents.Metadata.LastModified,
        Constants.Documents.Metadata.Flags,
        Constants.Documents.Metadata.Collection,
        Constants.Documents.Metadata.RavenClrType,
        Constants.Documents.Metadata.Attachments,
        Constants.Documents.Metadata.Counters,
        Constants.Documents.Metadata.TimeSeries
    };

    /// <summary>Reads the metadata of a loaded <paramref name="entity"/> that a replacing save would drop.</summary>
    public static List<KeyValuePair<string, object>> Capture(IAsyncDocumentSession session, object entity) =>
        session.Advanced.GetMetadataFor(entity)
            .Where(m => !ServerManagedKeys.Contains(m.Key))
            .ToList();

    /// <summary>Adds captured metadata to a newly stored <paramref name="entity"/>, keeping keys it already has.</summary>
    public static void Restore(IAsyncDocumentSession session, object entity,
        IEnumerable<KeyValuePair<string, object>> captured)
    {
        var metadata = session.Advanced.GetMetadataFor(entity);
        foreach (var (key, value) in captured)
        {
            if (!metadata.ContainsKey(key))
            {
                metadata[key] = value;
            }
        }
    }
}
