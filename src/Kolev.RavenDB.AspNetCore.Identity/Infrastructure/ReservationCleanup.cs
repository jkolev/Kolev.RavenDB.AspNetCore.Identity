using Raven.Client.Documents;
using Raven.Client.Documents.Operations.CompareExchange;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

/// <summary>Releases the compare/exchange values a removed user or role left behind.</summary>
internal static class ReservationCleanup
{
    private const int PageSize = 1024;

    /// <summary>
    /// Deletes every value under <paramref name="prefixes"/> that points at <paramref name="ownerId"/>, and the
    /// owner's stamp value. Each delete is conditional on the index just read, so a value that changes meanwhile is
    /// left alone.
    /// </summary>
    /// <returns>The number of values deleted.</returns>
    public static async Task<int> ReleaseAsync(IDocumentStore store, string database, string ownerId,
        IEnumerable<string> prefixes, string stampKey, CancellationToken cancellationToken)
    {
        var operations = store.Operations.ForDatabase(database);

        // Collect first: deleting while paging would shift the pages.
        var owned = new List<(string Key, long Index)>();
        foreach (var prefix in prefixes)
        {
            for (var start = 0; ; start += PageSize)
            {
                var page = await operations.SendAsync(
                    new GetCompareExchangeValuesOperation<string>(prefix, start, PageSize), token: cancellationToken);
                owned.AddRange(page
                    .Where(p => string.Equals(p.Value.Value, ownerId, StringComparison.OrdinalIgnoreCase))
                    .Select(p => (p.Key, p.Value.Index)));
                if (page.Count < PageSize)
                {
                    break;
                }
            }
        }

        var stamp = await operations.SendAsync(new GetCompareExchangeValueOperation<string>(stampKey),
            token: cancellationToken);
        if (stamp != null)
        {
            owned.Add((stampKey, stamp.Index));
        }

        var released = 0;
        foreach (var (key, index) in owned)
        {
            var result = await operations.SendAsync(new DeleteCompareExchangeValueOperation<string>(key, index),
                token: cancellationToken);
            if (result.Successful)
            {
                released++;
            }
        }

        return released;
    }
}
