using Raven.Client.Documents;
using Raven.Client.Documents.Operations.CompareExchange;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

/// <summary>Releases the compare/exchange values a removed user or role left behind.</summary>
internal static class ReservationCleanup
{
    private const int PageSize = 1024;

    /// <summary>
    /// Deletes every value under <paramref name="prefixes"/> that points at <paramref name="ownerId"/>, and the
    /// owner's stamp value; with <paramref name="retireStamp"/>, sets the stamp value to
    /// <see cref="Conventions.DeletedStampValue"/> instead (creating it if missing), so the ID isn't reused. Each
    /// write is conditional on the index just read, so a value that changes meanwhile is left alone. Values with an
    /// index above <paramref name="maxIndex"/> (the barrier that showed the owner missing) are left alone too: they
    /// were written afterwards, by a user or role created again with that ID.
    /// </summary>
    /// <returns>The number of values deleted or retired.</returns>
    public static async Task<int> ReleaseAsync(IDocumentStore store, string database, string ownerId,
        IEnumerable<string> prefixes, string stampKey, long maxIndex, CancellationToken cancellationToken,
        bool retireStamp = false)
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
                    .Where(p => p.Value.Index <= maxIndex &&
                                string.Equals(p.Value.Value, ownerId, StringComparison.OrdinalIgnoreCase))
                    .Select(p => (p.Key, p.Value.Index)));
                if (page.Count < PageSize)
                {
                    break;
                }
            }
        }

        var stamp = await operations.SendAsync(new GetCompareExchangeValueOperation<string>(stampKey),
            token: cancellationToken);
        if (stamp != null && stamp.Index > maxIndex)
        {
            // Written after the barrier, by a user or role created again with this ID.
            stamp = null;
            retireStamp = false;
        }

        var released = 0;
        if (retireStamp)
        {
            // Index 0 creates the value only if it's still missing, so it fails if a create takes it meanwhile.
            if (stamp?.Value != Conventions.DeletedStampValue)
            {
                var result = await operations.SendAsync(new PutCompareExchangeValueOperation<string>(stampKey,
                    Conventions.DeletedStampValue, stamp?.Index ?? 0), token: cancellationToken);
                if (result.Successful)
                {
                    released++;
                }
            }
        }
        else if (stamp != null)
        {
            owned.Add((stampKey, stamp.Index));
        }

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
