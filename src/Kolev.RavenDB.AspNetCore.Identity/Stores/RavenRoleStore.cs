using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Raven.Client.Documents;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Queries;
using Raven.Client.Documents.Session;
using Raven.Client.Exceptions;
using Parameters = Raven.Client.Parameters;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Models;

namespace Kolev.RavenDB.AspNetCore.Identity.Stores;

/// <summary>Stores <typeparamref name="TRole"/> documents for <see cref="RoleManager{TRole}"/>.</summary>
/// <typeparam name="TRole">The role type.</typeparam>
/// <typeparam name="TUser">The user type; deleting a role removes its ID from these users.</typeparam>
/// <remarks>
/// <para>
/// Role IDs come from your RavenDB conventions, like user IDs. Names are kept unique by a
/// <c>roles/{name}</c> compare/exchange reservation (<see cref="Conventions.RoleNameCompareExchangeKeyFor"/>)
/// whose value is the role's ID, so a role can be renamed and lookups by name never use an index.
/// </para>
/// <para>
/// Reads use the request session. Create, update and delete open their own cluster-wide session and commit the
/// role document, its name reservation and its <c>rolestamps/</c> value together, so a write based on an outdated
/// copy fails with ConcurrencyFailure and a taken name fails with DuplicateRoleName.
/// </para>
/// <para>
/// Role IDs are never reused. Deleting a role leaves its <c>rolestamps/</c> value set to <c>deleted</c>, and creating
/// a role with that ID returns DuplicateRoleId. So a user that still lists a deleted role's ID (its removal from users
/// is best-effort) never gets a new role through it; reads skip IDs whose role is gone.
/// </para>
/// <para>
/// Role claims are stored on the role document and saved by <see cref="UpdateAsync"/>, which
/// <c>RoleManager.AddClaimAsync</c> and <c>RemoveClaimAsync</c> call for you.
/// </para>
/// </remarks>
public class RavenRoleStore<TRole, TUser> : IQueryableRoleStore<TRole>, IRoleClaimStore<TRole>
    where TRole : RavenIdentityRole, new()
    where TUser : RavenIdentityUser
{
    private bool _disposed;
    private readonly IAsyncDocumentSession _session;
    private readonly ILogger _logger;

    public RavenRoleStore(IAsyncDocumentSession session, ILogger<RavenRoleStore<TRole, TUser>> logger,
        IdentityErrorDescriber? describer = null)
    {
        _session = session;
        _logger = logger;
        ErrorDescriber = describer ?? new IdentityErrorDescriber();
    }

    /// <summary>Describes errors returned in <see cref="IdentityResult"/>s.</summary>
    public IdentityErrorDescriber ErrorDescriber { get; set; }

    /// <summary>How long removing a deleted role's ID from users waits for the users index.</summary>
    public TimeSpan MembershipCleanupStaleTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public void Dispose()
    {
        _disposed = true;
    }

    /// <summary>The error code returned when creating a role whose preset ID is already taken.</summary>
    public const string DuplicateRoleIdCode = "DuplicateRoleId";

    /// <inheritdoc />
    /// <remarks>
    /// A name ending in <c>/</c> or <c>|</c> returns InvalidRoleName: RavenDB doesn't accept compare/exchange keys
    /// with those endings in a cluster-wide transaction. If <see cref="RavenIdentityRole.Id"/> is already set, it is
    /// used as the document ID: an existing document there, or an ID a deleted role had (role IDs are never reused),
    /// returns <see cref="DuplicateRoleIdCode"/>, and an ID ending in <c>/</c> or <c>|</c> throws
    /// <see cref="ArgumentException"/>. If the save fails with an exception
    /// other than a conflict, the new ID and stamp stay on the role, because the save may have committed; a retry
    /// then returns DuplicateRoleId if it did. A name held by a role of another collection (another role type sharing
    /// the database) is never taken over. An instance whose type the store's conventions put in another collection
    /// than <typeparamref name="TRole"/>'s (a subclass, by default) throws <see cref="InvalidOperationException"/>, as
    /// the store couldn't find it; so does an update of one.
    /// </remarks>
    public virtual async Task<IdentityResult> CreateAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var normalizedName = NormalizedNameOf(role);
        if (!IsValidName(normalizedName))
        {
            return IdentityResult.Failed(ErrorDescriber.InvalidRoleName(role.Name ?? normalizedName));
        }

        ThrowIfNotInRoleCollection(role);

        var presetId = string.IsNullOrWhiteSpace(role.Id) ? null : role.Id;
        if (presetId != null && !Conventions.CanUseRoleId(presetId))
        {
            throw new ArgumentException($"The role ID '{presetId}' {Conventions.IdRequirement}.", nameof(role));
        }

        var nameKey = Conventions.RoleNameCompareExchangeKeyFor(normalizedName);
        using var writeSession = OpenClusterWideSession();

        // Generate the ID now, so an ID from a custom convention gets the same checks as a preset one.
        var roleId = presetId ?? await NewDocumentIdAsync(role);

        // Atomic guards are off, so storing over an existing document would silently replace it.
        if (await writeSession.Advanced.ExistsAsync(roleId, cancellationToken))
        {
            return IdentityResult.Failed(DuplicateRoleId(roleId));
        }

        var nameReservation = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(nameKey, cancellationToken);
        if (nameReservation != null && !Conventions.SameId(nameReservation.Value, roleId) &&
            !await IsClaimableAsync(nameReservation, cancellationToken))
        {
            return IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(role.Name ?? normalizedName));
        }

        // Role IDs are never reused: any stamp value, including one a deleted role left, means the ID is taken. So a
        // user that still lists a deleted role's ID never gets this role through it.
        var stampKey = Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId);
        var existingStamp = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
        if (existingStamp != null)
        {
            return IdentityResult.Failed(await DescribeIdConflictAsync(roleId, presetId != null, cancellationToken));
        }

        var previousConcurrencyStamp = role.ConcurrencyStamp;
        role.ConcurrencyStamp = Guid.NewGuid().ToString();

        await writeSession.StoreAsync(role, roleId, cancellationToken);

        if (nameReservation == null)
        {
            writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(nameKey, roleId);
        }
        else
        {
            // Conditional on the index read above, like a create is conditional on the key not existing.
            nameReservation.Value = roleId;
        }

        // Fails if the value was created meanwhile: by another create with this ID, or by a delete that retired it.
        writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(stampKey, role.ConcurrencyStamp);

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (Exception e) when (IsConcurrencyConflict(e))
        {
            // Rejected as a whole, so nothing was saved; undo the in-memory changes.
            role.Id = presetId;
            role.ConcurrencyStamp = previousConcurrencyStamp;

            _logger.LogInformation(e, "Role name {RoleName} or role {RoleId} is already taken", normalizedName, roleId);
            // A reservation pointing at this ID belongs to a create that took it meanwhile: the ID conflict below.
            if (await IsNameHeldByAnotherAsync(nameKey, roleId, cancellationToken))
            {
                return IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(role.Name ?? normalizedName));
            }

            // The name is free, so the ID's stamp value was taken meanwhile.
            return IdentityResult.Failed(await DescribeIdConflictAsync(roleId, presetId != null, cancellationToken));
        }

        return IdentityResult.Success;
    }

    /// <inheritdoc />
    /// <remarks>
    /// A changed normalized name moves the name reservation in the same transaction, so renaming a role is
    /// supported and doesn't touch its users, who hold the role's ID. A deleted role that came back (restored from a
    /// revision or a backup) keeps its retired ID and returns <see cref="RoleIdRetiredCode"/>. On success or failure,
    /// the request session stops tracking the role, so a later save there can't write the rejected changes.
    /// </remarks>
    public virtual async Task<IdentityResult> UpdateAsync(TRole role, CancellationToken cancellationToken)
    {
        var result = await UpdateCoreAsync(role, cancellationToken);
        if (!result.Succeeded && !string.IsNullOrWhiteSpace(role.Id))
        {
            await EvictFromRequestSessionAsync(role.Id, CancellationToken.None);
        }

        return result;
    }

    private async Task<IdentityResult> UpdateCoreAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var roleId = IdOf(role);
        var normalizedName = NormalizedNameOf(role);
        ThrowIfNotInRoleCollection(role);

        using var writeSession = OpenClusterWideSession();

        var stampKey = Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId);
        var stored = writeSession.InCollectionOf(await writeSession.LoadAsync<TRole>(roleId, cancellationToken));
        // Null for a role saved outside the store (such as seeded through a regular session); it gets one now, and
        // creating it is conditional too.
        var stampReservation = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
        if (stored != null && stampReservation?.Value == Conventions.DeletedStampValue)
        {
            // A deleted role that came back (restored from a revision or a backup). Its ID stays retired.
            return IdentityResult.Failed(RoleIdRetired(roleId));
        }

        if (stored == null ||
            !string.Equals(stored.ConcurrencyStamp, role.ConcurrencyStamp, StringComparison.Ordinal) ||
            (stampReservation != null &&
             !string.Equals(stampReservation.Value, role.ConcurrencyStamp, StringComparison.Ordinal)))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        // Without a stamp value, nothing shows a delete that committed but that this node hasn't applied yet; creating
        // the value would then write the role back. Check again once earlier cluster-wide transactions are applied.
        if (stampReservation == null &&
            !await ClusterTransactionBarrier.ExistsAfterBarrierAsync(Store, DatabaseName, roleId, cancellationToken))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        var oldNameKey = RoleLookup.KeyOf(stored);
        var newNameKey = Conventions.RoleNameCompareExchangeKeyFor(normalizedName);
        var nameChanged = !string.Equals(oldNameKey, newNameKey, StringComparison.Ordinal);

        // Only a new name is checked, so a role stored earlier with such a name can still be updated.
        if (nameChanged && !IsValidName(normalizedName))
        {
            return IdentityResult.Failed(ErrorDescriber.InvalidRoleName(role.Name ?? normalizedName));
        }

        // Always ensure the name reservation exists; this backfills roles saved outside the store.
        if (IsValidName(normalizedName))
        {
            var nameReservation = await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(newNameKey, cancellationToken);
            if (nameReservation == null)
            {
                writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(newNameKey, roleId);
            }
            else if (Conventions.SameId(nameReservation.Value, roleId))
            {
                // Already ours.
            }
            else if (await IsClaimableAsync(nameReservation, cancellationToken))
            {
                nameReservation.Value = roleId;
            }
            else if (nameChanged)
            {
                return IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(role.Name ?? normalizedName));
            }
            else
            {
                // Two roles saved outside the store with the same name: log it, but don't block the update.
                _logger.LogWarning(
                    "Role {RoleId} shares name reservation {CompareExchangeKey} with {OwnerId}", roleId, newNameKey,
                    nameReservation.Value);
            }
        }

        if (nameChanged && oldNameKey != null)
        {
            var oldNameReservation = await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(oldNameKey, cancellationToken);
            if (oldNameReservation != null && Conventions.SameId(oldNameReservation.Value, roleId))
            {
                writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(oldNameReservation);
            }
        }

        // Save the caller's instance, keeping the stored metadata.
        var metadata = DocumentMetadata.Capture(writeSession, stored);
        writeSession.Advanced.Evict(stored);

        var previousConcurrencyStamp = role.ConcurrencyStamp;
        role.ConcurrencyStamp = Guid.NewGuid().ToString();
        await writeSession.StoreAsync(role, roleId, cancellationToken);
        DocumentMetadata.Restore(writeSession, role, metadata);
        // Conditional on its index: a write that committed after the check above makes this save fail.
        if (stampReservation == null)
        {
            writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(stampKey, role.ConcurrencyStamp);
        }
        else
        {
            stampReservation.Value = role.ConcurrencyStamp;
        }

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (Exception e) when (!IsConcurrencyConflict(e))
        {
            // A timeout or a dropped connection: the save may have committed. Keep the new stamp, which is right if it
            // did, and evict the request session's copy so a later save there can't write the role back without its
            // name reservation.
            await EvictFromRequestSessionAsync(roleId, CancellationToken.None);
            throw;
        }
        catch (Exception e)
        {
            role.ConcurrencyStamp = previousConcurrencyStamp;
            _logger.LogInformation(e, "Concurrency conflict updating role {RoleId}", roleId);
            return await DescribeConflictAsync(newNameKey, roleId, role.Name ?? normalizedName, cancellationToken);
        }

        await EvictFromRequestSessionAsync(roleId, cancellationToken);
        return IdentityResult.Success;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Deletes the role and its name reservation, and sets its stamp value to <c>deleted</c> in the same transaction,
    /// which retires the ID for good: an update racing the delete fails, and no role is created with the ID again.
    /// Then removes the ID from every <typeparamref name="TUser"/>, ignoring case. That second step is best-effort: its
    /// failure is logged, not thrown, and a user saved from a copy loaded earlier can still list the ID. Either way the
    /// ID is harmless, because it can't name another role. Deleting a role that is already gone (an earlier call, or a
    /// delete outside the store) releases its name reservation if it still points at it, retires the ID, reruns the
    /// cleanup and returns Success. It returns ConcurrencyFailure instead, and touches nothing, if a role with this ID
    /// exists again or its values changed meanwhile. A deleted role that comes back (restored from a revision or a
    /// backup) keeps its retired ID; a current copy of it can be deleted again. If the save fails with an exception
    /// other than a conflict, the delete may have committed: the request session stops tracking the role, the
    /// exception is rethrown, and the members are left for a retry with the same copy to clean up.
    /// </remarks>
    public virtual async Task<IdentityResult> DeleteAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var roleId = IdOf(role);

        using (var writeSession = OpenClusterWideSession())
        {
            var stored = writeSession.InCollectionOf(await writeSession.LoadAsync<TRole>(roleId, cancellationToken));
            if (stored != null)
            {
                var stampReservation = await writeSession.Advanced.ClusterTransaction
                    .GetCompareExchangeValueAsync<string>(
                        Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId), cancellationToken);
                // A retired ID whose document is back (restored from a revision or a backup, or saved again through
                // a regular session): the document's stamp is all there is to check, and the ID stays retired.
                var retired = stampReservation?.Value == Conventions.DeletedStampValue;
                if (!string.Equals(stored.ConcurrencyStamp, role.ConcurrencyStamp, StringComparison.Ordinal) ||
                    (stampReservation != null && !retired &&
                     !string.Equals(stampReservation.Value, role.ConcurrencyStamp, StringComparison.Ordinal)))
                {
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }

                // Retire the ID. Both are conditional: an update that commits first makes the delete fail, and one
                // that also found no value (a role saved outside the store) fails instead of writing the role back.
                if (retired)
                {
                    // Already retired.
                }
                else if (stampReservation == null)
                {
                    writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(
                        Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId), Conventions.DeletedStampValue);
                }
                else
                {
                    stampReservation.Value = Conventions.DeletedStampValue;
                }

                writeSession.Delete(stored);

                if (RoleLookup.KeyOf(stored) is { } storedNameKey && Conventions.CanUseKey(storedNameKey))
                {
                    var nameReservation = await writeSession.Advanced.ClusterTransaction
                        .GetCompareExchangeValueAsync<string>(storedNameKey, cancellationToken);
                    if (nameReservation != null && Conventions.SameId(nameReservation.Value, roleId))
                    {
                        writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(nameReservation);
                    }
                }

                try
                {
                    await writeSession.SaveChangesAsync(cancellationToken);
                }
                catch (Exception e) when (IsConcurrencyConflict(e))
                {
                    _logger.LogInformation(e, "Concurrency conflict deleting role {RoleId}", roleId);
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }
                catch
                {
                    // A timeout or a dropped connection: the delete may have committed, so evict the request
                    // session's copy. Members are left alone; a retry with this copy releases them.
                    await EvictFromRequestSessionAsync(roleId, CancellationToken.None);
                    throw;
                }
            }
            else
            {
                // The document may only look missing: a role created moments ago can have its values visible
                // before its document. Check again once every earlier cluster-wide transaction is applied.
                if (await ClusterTransactionBarrier.ExistsAfterBarrierAsync(Store, DatabaseName, roleId,
                        cancellationToken))
                {
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }

                // Already deleted, by an earlier call or outside the store. Release what still points at it.
                _logger.LogInformation("Role {RoleId} is already deleted; releasing its leftovers", roleId);
                // A copy without a name (a role saved outside the store) has no name reservation to release.
                var nameKey = RoleLookup.KeyOf(role);
                var nameReservation = nameKey != null && Conventions.CanUseKey(nameKey)
                    ? await writeSession.Advanced.ClusterTransaction
                        .GetCompareExchangeValueAsync<string>(nameKey, cancellationToken)
                    : null;
                var ownsName = nameReservation != null && Conventions.SameId(nameReservation.Value, roleId);
                if (ownsName)
                {
                    writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(nameReservation!);
                }

                var stampKey = Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId);
                var stampReservation = await writeSession.Advanced.ClusterTransaction
                    .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
                var retire = true;
                if (stampReservation == null)
                {
                    // Removed outside the store before it had one: retire the ID now. Fails if a create takes it.
                    writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(stampKey,
                        Conventions.DeletedStampValue);
                }
                else if (stampReservation.Value == Conventions.DeletedStampValue)
                {
                    // Already retired.
                    retire = false;
                }
                else if (string.Equals(stampReservation.Value, role.ConcurrencyStamp, StringComparison.Ordinal))
                {
                    stampReservation.Value = Conventions.DeletedStampValue;
                }
                else
                {
                    // A newer role with this ID (perhaps one whose document isn't visible yet): release nothing.
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }

                if (ownsName || retire)
                {
                    try
                    {
                        await writeSession.SaveChangesAsync(cancellationToken);
                    }
                    catch (Exception e) when (IsConcurrencyConflict(e))
                    {
                        // Something changed them meanwhile, such as a new role with the same ID. Don't touch its
                        // members.
                        _logger.LogInformation(e, "Leftovers of role {RoleId} changed while releasing them", roleId);
                        return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                    }
                    catch
                    {
                        await EvictFromRequestSessionAsync(roleId, CancellationToken.None);
                        throw;
                    }
                }
            }
        }

        await EvictFromRequestSessionAsync(roleId, CancellationToken.None);
        // The role is already deleted, so a cancelled request mustn't make this throw.
        await RemoveRoleFromUsersAsync(roleId, CancellationToken.None);
        return IdentityResult.Success;
    }

    /// <summary>
    /// Releases the name reservation of a role whose document was removed outside the store, such as in the Studio,
    /// when you don't have a copy of it, retires its ID (its stamp value becomes <c>deleted</c>, so the ID isn't
    /// reused) and removes the ID from users.
    /// </summary>
    /// <remarks>
    /// Call it only for a role you know was removed: it scans every role name reservation. With a copy of the removed
    /// role, <see cref="DeleteAsync"/> does the same without scanning.
    /// </remarks>
    /// <returns>The number of values released or retired.</returns>
    /// <exception cref="InvalidOperationException">The role still exists; delete it with <c>RoleManager.DeleteAsync</c>.</exception>
    /// <remarks>
    /// If a role is created with the ID while this runs, its values and members are left alone.
    /// </remarks>
    public virtual async Task<int> ReleaseReservationsOfRemovedRoleAsync(string roleId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(roleId);

        // After the barrier, so a role created moments ago isn't taken for a removed one. Values written after it
        // belong to a role created again with this ID, and are left alone.
        var (exists, barrierIndex) =
            await ClusterTransactionBarrier.CheckExistsAfterBarrierAsync(Store, DatabaseName, roleId, cancellationToken);
        if (exists)
        {
            throw new InvalidOperationException($"Role '{roleId}' still exists; delete it with RoleManager.DeleteAsync.");
        }

        var (released, idTakenAgain) = await ReservationCleanup.ReleaseAsync(Store, DatabaseName, roleId,
            [Conventions.RoleNameReservationKeyPrefix], Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId),
            barrierIndex, cancellationToken, retireStamp: true);
        _logger.LogInformation("Released {Count} values left by removed role {RoleId}", released, roleId);
        if (idTakenAgain)
        {
            // A role was created with this ID meanwhile; its members are its own.
            _logger.LogWarning("Role {RoleId} was created again while releasing; its members were left alone", roleId);
            return released;
        }

        await RemoveRoleFromUsersAsync(roleId, CancellationToken.None);
        return released;
    }

    /// <inheritdoc />
    /// <remarks>Null until the role is created.</remarks>
    public virtual Task<string> GetRoleIdAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        return Task.FromResult(role.Id!);
    }

    public virtual Task<string?> GetRoleNameAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        return Task.FromResult(role.Name);
    }

    public virtual Task SetRoleNameAsync(TRole role, string? roleName, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        role.Name = roleName;
        return Task.CompletedTask;
    }

    public virtual Task<string?> GetNormalizedRoleNameAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        return Task.FromResult(role.NormalizedName);
    }

    public virtual Task SetNormalizedRoleNameAsync(TRole role, string? normalizedName,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        role.NormalizedName = normalizedName;
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    /// <remarks>Returns null for an empty ID. See <see cref="LoadRoleAsync"/> for how the role is read.</remarks>
    public virtual async Task<TRole?> FindByIdAsync(string roleId, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentNullException.ThrowIfNull(roleId);
        if (string.IsNullOrWhiteSpace(roleId))
        {
            return null;
        }

        return await LoadRoleAsync(roleId, cancellationToken);
    }

    /// <inheritdoc />
    /// <remarks>
    /// Reads the name reservation, then loads the role, so a role created or renamed through the store is found at
    /// once. A role renamed outside the store isn't found by its old name. A role saved outside the store has no
    /// reservation until its first update through the store, so it's found through an index query, which can miss
    /// one saved moments ago. Returns null for an empty name.
    /// </remarks>
    public virtual async Task<TRole?> FindByNameAsync(string normalizedRoleName, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentNullException.ThrowIfNull(normalizedRoleName);
        if (string.IsNullOrWhiteSpace(normalizedRoleName))
        {
            return null;
        }

        return await RoleLookup.FindRoleAsync<TRole>(Store, DatabaseName, normalizedRoleName, cancellationToken);
    }

    /// <summary>Loads a role through a short-lived session on the request session's database.</summary>
    /// <remarks>
    /// Identity looks up every role of a user when it builds the sign-in principal, so reading through the request
    /// session would use up its request limit (30 by default) for a user in many roles. The role isn't tracked by the
    /// request session, which is fine: <see cref="UpdateAsync"/> saves the instance you pass through its own session.
    /// </remarks>
    private async Task<TRole?> LoadRoleAsync(string roleId, CancellationToken cancellationToken)
    {
        using var session = Store.OpenAsyncSession(DatabaseName);
        return session.InCollectionOf(await session.LoadAsync<TRole>(roleId, cancellationToken));
    }

    /// <inheritdoc />
    /// <remarks>
    /// A RavenDB query on the request session, served by an auto index, so a role created or deleted moments ago
    /// may be missing or still listed. Enumerate it with the async helpers in <c>Raven.Client.Documents</c>, such as
    /// <c>ToListAsync</c>; synchronous enumeration isn't supported on an async session. The server caps results
    /// that aren't paged, so page with <c>Skip</c> and <c>Take</c> if you have many roles.
    /// </remarks>
    public virtual IQueryable<TRole> Roles
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _session.Query<TRole>();
        }
    }

    public virtual Task<IList<Claim>> GetClaimsAsync(TRole role, CancellationToken cancellationToken = default)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        return Task.FromResult<IList<Claim>>(role.Claims.Select(c => c.ToClaim()).ToList());
    }

    /// <inheritdoc />
    /// <remarks>Changes the role in memory; <c>RoleManager.AddClaimAsync</c> then saves it with UpdateAsync.</remarks>
    public virtual Task AddClaimAsync(TRole role, Claim claim, CancellationToken cancellationToken = default)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        ArgumentNullException.ThrowIfNull(claim);
        role.Claims.Add(RavenIdentityRoleClaim.FromClaim(claim));
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Removes every claim with the same type and value. Changes the role in memory;
    /// <c>RoleManager.RemoveClaimAsync</c> then saves it with UpdateAsync.
    /// </remarks>
    public virtual Task RemoveClaimAsync(TRole role, Claim claim, CancellationToken cancellationToken = default)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        ArgumentNullException.ThrowIfNull(claim);
        role.Claims.RemoveAll(c => c.Matches(claim));
        return Task.CompletedTask;
    }

    private IDocumentStore Store => _session.Advanced.DocumentStore;

    /// <summary>The request session's database; all store operations target it.</summary>
    protected string DatabaseName =>
        (_session as InMemoryDocumentSessionOperations)?.DatabaseName ?? Store.Database;

    /// <summary>Opens a cluster-wide session for writes on the request session's database.</summary>
    /// <remarks>
    /// Atomic guards are off, as in the user store; the <c>rolestamps/</c> value covers what they would protect.
    /// </remarks>
    protected virtual IAsyncDocumentSession OpenClusterWideSession() =>
        Store.OpenAsyncSession(new SessionOptions
        {
            Database = DatabaseName,
            TransactionMode = TransactionMode.ClusterWide,
            DisableAtomicDocumentWritesInClusterWideTransaction = true
        });

    /// <summary>Maps a failed save to DuplicateRoleName if another role holds the name, else ConcurrencyFailure.</summary>
    private async Task<IdentityResult> DescribeConflictAsync(string nameKey, string? roleId, string roleName,
        CancellationToken cancellationToken) =>
        await IsNameHeldByAnotherAsync(nameKey, roleId, cancellationToken)
            ? IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(roleName))
            : IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());

    private async Task<bool> IsNameHeldByAnotherAsync(string nameKey, string? roleId,
        CancellationToken cancellationToken)
    {
        var reservation = await Store.Operations.ForDatabase(DatabaseName)
            .SendAsync(new GetCompareExchangeValueOperation<string>(nameKey), token: cancellationToken);
        // A stale reservation (its role is gone or renamed) isn't held: the failed save may have claimed it.
        return reservation != null && !Conventions.SameId(reservation.Value, roleId) &&
               !await IsClaimableAsync(reservation, cancellationToken);
    }

    private static bool IsFree(CompareExchangeValue<string> reservation) => string.IsNullOrEmpty(reservation.Value);

    /// <summary>
    /// Whether a name reservation held by someone else can be claimed: an empty one, or one whose role no longer
    /// exists or no longer has that name. Claims are conditional on the index read.
    /// </summary>
    /// <remarks>
    /// The reservation must have been read before this is called. A cluster-wide transaction's compare/exchange
    /// values can be visible before its documents, so the role is loaded only after
    /// <see cref="ClusterTransactionBarrier"/>: a role that committed before the reservation was read is then visible.
    /// </remarks>
    private async Task<bool> IsClaimableAsync(CompareExchangeValue<string> reservation,
        CancellationToken cancellationToken)
    {
        if (IsFree(reservation))
        {
            return true;
        }

        await ClusterTransactionBarrier.AwaitAsync(Store, DatabaseName, cancellationToken);
        var (owners, foreign) = await SessionExtensions.LoadOwnersAsync<TRole>(Store, DatabaseName,
            [reservation.Value], cancellationToken);
        if (foreign.Contains(reservation.Value))
        {
            // Another role type in the same database (reservation keys don't name the type): it stays held.
            return false;
        }

        owners.TryGetValue(reservation.Value, out var owner);
        if (owner != null && string.Equals(RoleLookup.KeyOf(owner), reservation.Key, StringComparison.Ordinal))
        {
            return false;
        }

        _logger.LogInformation("Name reservation {CompareExchangeKey} is stale: role {RoleId} is gone or renamed",
            reservation.Key, reservation.Value);
        return true;
    }

    /// <summary>A new document ID for <paramref name="role"/> from the store's conventions.</summary>
    private async Task<string> NewDocumentIdAsync(TRole role)
    {
        var id = await Store.Conventions.GenerateDocumentIdAsync(DatabaseName, role);
        if (string.IsNullOrWhiteSpace(id) || !Conventions.CanUseRoleId(id))
        {
            throw new InvalidOperationException(
                $"The ID convention returned '{id}'. A role ID must be complete, and {Conventions.IdRequirement}.");
        }

        return id;
    }

    /// <summary>
    /// The error code returned when updating a role whose ID was retired by an earlier delete: the role document came
    /// back (restored from a revision or a backup) after it was deleted.
    /// </summary>
    public const string RoleIdRetiredCode = "RoleIdRetired";

    private static IdentityError RoleIdRetired(string id) => new()
    {
        Code = RoleIdRetiredCode,
        Description =
            $"The role '{id}' was deleted and its ID is retired, so it can't be changed. Delete it, and create it " +
            "again to keep it; it gets a new ID."
    };

    private static IdentityError DuplicateRoleId(string id, string? detail = null) => new()
    {
        Code = DuplicateRoleIdCode,
        Description = detail == null
            ? $"A role with ID '{id}' already exists."
            : $"The role ID '{id}' is still in use. {detail}"
    };

    /// <summary>
    /// The error for a create whose ID's stamp value is taken: DuplicateRoleId, explaining a deleted or removed role,
    /// or ConcurrencyFailure for a generated ID whose value is gone again.
    /// </summary>
    private async Task<IdentityError> DescribeIdConflictAsync(string roleId, bool preset,
        CancellationToken cancellationToken)
    {
        var stamp = await Store.Operations.ForDatabase(DatabaseName).SendAsync(
            new GetCompareExchangeValueOperation<string>(Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId)),
            token: cancellationToken);
        if (stamp == null)
        {
            return preset ? DuplicateRoleId(roleId) : ErrorDescriber.ConcurrencyFailure();
        }

        if (stamp.Value == Conventions.DeletedStampValue)
        {
            return DuplicateRoleId(roleId, preset
                ? "A deleted role had it, and role IDs aren't reused; choose another ID."
                : "A deleted role had it, and role IDs aren't reused. Your ID convention generated it, so it can't " +
                  "give a new role an ID a deleted role had; an ID derived from the role's name can't be used again.");
        }

        return await ClusterTransactionBarrier.ExistsAfterBarrierAsync(Store, DatabaseName, roleId, cancellationToken)
            ? DuplicateRoleId(roleId)
            : DuplicateRoleId(roleId,
                "It belonged to a role removed outside the store, and role IDs aren't reused; choose another ID. " +
                "Release the removed role's name with DeleteAsync and a copy of the role, or with " +
                "ReleaseReservationsOfRemovedRoleAsync.");
    }

    private async Task RemoveRoleFromUsersAsync(string roleId, CancellationToken cancellationToken)
    {
        try
        {
            await RemoveRoleFromUsersCoreAsync(roleId, cancellationToken);
        }
        catch (Exception e)
        {
            _logger.LogWarning(e,
                "Couldn't remove deleted role {RoleId} from users; the ID is retired, so they don't get another role",
                roleId);
        }
    }

    /// <summary>Removes <paramref name="roleId"/> from every user that lists it, ignoring case like document IDs.</summary>
    /// <remarks>
    /// One patch by query, which doesn't change the users' stamps: a user saved later from a copy loaded earlier can
    /// list the ID again. That's harmless, because the ID is retired. Waits for the users index, so users added to the
    /// role just before are included.
    /// </remarks>
    private async Task RemoveRoleFromUsersCoreAsync(string roleId, CancellationToken cancellationToken)
    {
        var collection = Store.Conventions.GetCollectionName(typeof(TUser)).Replace("\\", "\\\\").Replace("'", "\\'");
        var query = new IndexQuery
        {
            Query = $$"""
                      from '{{collection}}' as u
                      where u.Roles = $role
                      update {
                          var role = $role.toLowerCase();
                          u.Roles = u.Roles.filter(r => r == null || r.toLowerCase() !== role);
                      }
                      """,
            QueryParameters = new Parameters { ["role"] = roleId }
        };

        var operation = await Store.Operations.ForDatabase(DatabaseName).SendAsync(
            new PatchByQueryOperation(query,
                new QueryOperationOptions { StaleTimeout = MembershipCleanupStaleTimeout }),
            token: cancellationToken);
        await operation.WaitForCompletionAsync(cancellationToken);
    }

    /// <summary>Evicts whichever instance the request session tracks for <paramref name="roleId"/>.</summary>
    /// <remarks>Whatever type the session tracks it as, so it never throws after a write committed.</remarks>
    private Task EvictFromRequestSessionAsync(string roleId, CancellationToken cancellationToken)
    {
        _session.EvictTracked(roleId);
        return Task.CompletedTask;
    }

    /// <summary>False for names whose reservation key RavenDB would reject in a cluster-wide transaction.</summary>
    private static bool IsValidName(string normalizedName) => Conventions.CanReserveRoleName(normalizedName);

    private static bool IsConcurrencyConflict(Exception e) =>
        e is ConcurrencyException or ClusterTransactionConcurrencyException;

    private static string NormalizedNameOf(TRole role)
    {
        var name = string.IsNullOrWhiteSpace(role.NormalizedName) ? role.Name : role.NormalizedName;
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("The role must have a name.", nameof(role));
        }

        return name;
    }

    /// <summary>
    /// Throws if the store's conventions put <paramref name="role"/>'s type in another collection than
    /// <typeparamref name="TRole"/>'s, where the store, which reads and writes <typeparamref name="TRole"/>'s
    /// collection, couldn't find it.
    /// </summary>
    private void ThrowIfNotInRoleCollection(TRole role)
    {
        var collection = Store.Conventions.GetCollectionName(role.GetType());
        var expected = Store.Conventions.GetCollectionName(typeof(TRole));
        if (!string.Equals(collection, expected, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"A {role.GetType().Name} is saved in the '{collection}' collection, but this store reads roles from " +
                $"'{expected}'. Register the stores for {role.GetType().Name}, or map it to '{expected}' with the " +
                "store's FindCollectionName convention.");
        }
    }

    private static string IdOf(TRole role) =>
        string.IsNullOrWhiteSpace(role.Id)
            ? throw new ArgumentException("The role can't have a null ID.", nameof(role))
            : role.Id;

    private void ThrowIfNullDisposedCancelled(TRole role, CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(role);
        token.ThrowIfCancellationRequested();
    }

    private void ThrowIfDisposedOrCancelled(CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        token.ThrowIfCancellationRequested();
    }
}
