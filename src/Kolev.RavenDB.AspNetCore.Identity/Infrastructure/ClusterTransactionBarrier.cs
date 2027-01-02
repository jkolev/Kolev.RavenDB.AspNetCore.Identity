using Raven.Client.Documents;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

/// <summary>
/// Makes the documents of cluster-wide transactions that committed earlier visible to later reads from the same store.
/// </summary>
/// <remarks>
/// <para>
/// A cluster-wide transaction's compare/exchange values are in the cluster state as soon as it commits, but each node
/// applies its documents afterwards. Another request can therefore see a user's reservations while
/// the user's document still reads as missing, and take the user for one removed outside the store.
/// </para>
/// <para>
/// A database applies cluster-wide transactions in commit order, and a node answers one only after applying its
/// documents. The store remembers that transaction's index and sends it with later requests, so a node waits until it
/// has applied it before answering. After <see cref="AwaitAsync"/>, a session opened from the same store sees every
/// document committed by a cluster-wide transaction before the barrier.
/// </para>
/// </remarks>
internal static class ClusterTransactionBarrier
{
    /// <summary>The prefix of the short-lived compare/exchange values the barrier writes.</summary>
    public const string KeyPrefix = "identity-barriers/";

    /// <summary>
    /// Commits a cluster-wide transaction that creates a short-lived value, then deletes the value.
    /// </summary>
    /// <returns>
    /// The barrier's cluster index: every compare/exchange value with a higher index was written after the barrier.
    /// </returns>
    /// <exception cref="InvalidOperationException">The save didn't report the barrier's index.</exception>
    public static async Task<long> AwaitAsync(IDocumentStore store, string database, CancellationToken cancellationToken)
    {
        var key = KeyPrefix + Guid.NewGuid().ToString("N");
        long index;
        using (var session = store.OpenAsyncSession(new SessionOptions
               {
                   Database = database,
                   TransactionMode = TransactionMode.ClusterWide,
                   DisableAtomicDocumentWritesInClusterWideTransaction = true
               }))
        {
            var value = session.Advanced.ClusterTransaction.CreateCompareExchangeValue(key, string.Empty);
            await session.SaveChangesAsync(cancellationToken);
            // The save reports the value's index back, so there's no read that could reach a node that hasn't
            // applied it yet (with a read balance setting such as RoundRobin).
            index = value.Index;
        }

        if (index <= 0)
        {
            // Callers compare values to this index to leave newer ones alone; guessing would release them.
            throw new InvalidOperationException($"The cluster-wide barrier '{key}' didn't report its index; try again.");
        }

        // Not needed for the barrier; only keeps the values from piling up. A leftover one is harmless.
        try
        {
            await store.Operations.ForDatabase(database).SendAsync(
                new DeleteCompareExchangeValueOperation<string>(key, index), token: CancellationToken.None);
        }
        catch (Exception)
        {
            // Left for later; the barrier itself succeeded.
        }

        return index;
    }

    /// <summary>
    /// Runs the barrier, then checks through a new session whether <paramref name="id"/> exists.
    /// </summary>
    public static async Task<bool> ExistsAfterBarrierAsync(IDocumentStore store, string database, string id,
        CancellationToken cancellationToken) =>
        (await CheckExistsAfterBarrierAsync(store, database, id, cancellationToken)).Exists;

    /// <summary>Like <see cref="ExistsAfterBarrierAsync"/>, also returning the barrier's index.</summary>
    public static async Task<(bool Exists, long BarrierIndex)> CheckExistsAfterBarrierAsync(IDocumentStore store,
        string database, string id, CancellationToken cancellationToken)
    {
        var barrierIndex = await AwaitAsync(store, database, cancellationToken);
        using var session = store.OpenAsyncSession(database);
        return (await session.Advanced.ExistsAsync(id, cancellationToken), barrierIndex);
    }
}
