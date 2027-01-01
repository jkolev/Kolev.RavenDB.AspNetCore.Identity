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

    /// <summary>How long deleting a role waits for the users index before removing the role's ID from users.</summary>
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
    /// used as the document ID: an existing document there returns <see cref="DuplicateRoleIdCode"/>, and an ID
    /// ending in <c>/</c> or <c>|</c> throws <see cref="ArgumentException"/>. A preset ID is first removed from every
    /// <typeparamref name="TUser"/> that still lists it from a deleted role, so they don't get the new role; if that
    /// fails, the role isn't created and <see cref="RoleIdStillAssignedCode"/> is returned. If the save fails with an exception
    /// other than a conflict, the new ID and stamp stay on the role, because the save may have committed; a retry
    /// then returns DuplicateRoleId if it did.
    /// </remarks>
    public virtual async Task<IdentityResult> CreateAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var normalizedName = NormalizedNameOf(role);
        if (!IsValidName(normalizedName))
        {
            return IdentityResult.Failed(ErrorDescriber.InvalidRoleName(role.Name ?? normalizedName));
        }

        var presetId = string.IsNullOrWhiteSpace(role.Id) ? null : role.Id;
        if (presetId != null && !Conventions.CanReserve(presetId))
        {
            throw new ArgumentException(
                $"The role ID '{presetId}' can't end in '/' or '|': RavenDB doesn't accept such IDs in a cluster-wide transaction.",
                nameof(role));
        }

        var nameKey = Conventions.RoleNameCompareExchangeKeyFor(normalizedName);
        using var writeSession = OpenClusterWideSession();

        // Atomic guards are off, so storing over an existing document would silently replace it.
        if (presetId != null && await writeSession.Advanced.ExistsAsync(presetId, cancellationToken))
        {
            return IdentityResult.Failed(DuplicateRoleId(presetId));
        }

        var nameReservation = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(nameKey, cancellationToken);
        if (nameReservation != null && !IsFree(nameReservation))
        {
            return IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(role.Name ?? normalizedName));
        }

        // A role deleted earlier with this ID may have left it on users (its cleanup can fail), and those users
        // would get the new role. Remove it first, and don't create the role if that can't finish.
        if (presetId != null)
        {
            try
            {
                await RemoveRoleFromUsersCoreAsync(presetId, cancellationToken);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                _logger.LogWarning(e, "Couldn't remove role ID {RoleId} from users before creating a role with it",
                    presetId);
                return IdentityResult.Failed(RoleIdStillAssigned(presetId));
            }
        }

        var previousConcurrencyStamp = role.ConcurrencyStamp;
        role.ConcurrencyStamp = Guid.NewGuid().ToString();

        await writeSession.StoreAsync(role, cancellationToken);
        var roleId = IdOf(role);

        if (nameReservation == null)
        {
            writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(nameKey, roleId);
        }
        else
        {
            // Conditional on its index, like a create is conditional on the key not existing.
            nameReservation.Value = roleId;
        }

        writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(
            Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId), role.ConcurrencyStamp);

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
            if (await IsNameHeldByAnotherAsync(nameKey, roleId: null, cancellationToken))
            {
                return IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(role.Name ?? normalizedName));
            }

            if (presetId == null)
            {
                return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
            }

            // The name is free, so the preset ID's stamp value is taken: by another create, or by a role removed
            // outside the store whose values were never released.
            return IdentityResult.Failed(await IsLeftoverOfRemovedRoleAsync(presetId, cancellationToken)
                ? DuplicateRoleId(presetId,
                    "It belonged to a role removed outside the store whose reservations are still held; release " +
                    "them with DeleteAsync and a copy of the role, or with ReleaseReservationsOfRemovedRoleAsync.")
                : DuplicateRoleId(presetId));
        }

        return IdentityResult.Success;
    }

    /// <inheritdoc />
    /// <remarks>
    /// A changed normalized name moves the name reservation in the same transaction, so renaming a role is
    /// supported and doesn't touch its users, who hold the role's ID.
    /// </remarks>
    public virtual async Task<IdentityResult> UpdateAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var roleId = IdOf(role);
        var normalizedName = NormalizedNameOf(role);

        using var writeSession = OpenClusterWideSession();

        var stored = await writeSession.LoadAsync<TRole>(roleId, cancellationToken);
        var stampReservation = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId),
                cancellationToken);
        if (stored == null || stampReservation == null ||
            !string.Equals(stored.ConcurrencyStamp, role.ConcurrencyStamp, StringComparison.Ordinal) ||
            !string.Equals(stampReservation.Value, role.ConcurrencyStamp, StringComparison.Ordinal))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        var oldNameKey = Conventions.RoleNameCompareExchangeKeyFor(NormalizedNameOf(stored));
        var newNameKey = Conventions.RoleNameCompareExchangeKeyFor(normalizedName);
        if (!string.Equals(oldNameKey, newNameKey, StringComparison.Ordinal))
        {
            // Only a new name is checked, so a role stored earlier with such a name can still be updated.
            if (!IsValidName(normalizedName))
            {
                return IdentityResult.Failed(ErrorDescriber.InvalidRoleName(role.Name ?? normalizedName));
            }

            var newNameReservation = await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(newNameKey, cancellationToken);
            if (newNameReservation == null)
            {
                writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(newNameKey, roleId);
            }
            else if (newNameReservation.Value == roleId)
            {
                // Already ours.
            }
            else if (IsFree(newNameReservation))
            {
                newNameReservation.Value = roleId;
            }
            else
            {
                return IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(role.Name ?? normalizedName));
            }

            var oldNameReservation = await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(oldNameKey, cancellationToken);
            if (oldNameReservation?.Value == roleId)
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
        stampReservation.Value = role.ConcurrencyStamp;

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
    /// Deletes the role with its name reservation and stamp value, then removes its ID from every
    /// <typeparamref name="TUser"/>, ignoring case. That second step's failure is logged, not thrown: generated IDs
    /// aren't reused, and creating a role with a preset ID first removes that ID from users. Deleting a role that is
    /// already gone (an earlier call, or a delete outside the store) releases its name reservation and stamp value if
    /// they still point at it, reruns the cleanup and returns Success. It returns ConcurrencyFailure instead, and
    /// touches nothing, if a role with this ID exists again or its values changed meanwhile.
    /// </remarks>
    public virtual async Task<IdentityResult> DeleteAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var roleId = IdOf(role);

        using (var writeSession = OpenClusterWideSession())
        {
            var stored = await writeSession.LoadAsync<TRole>(roleId, cancellationToken);
            if (stored != null)
            {
                var stampReservation = await writeSession.Advanced.ClusterTransaction
                    .GetCompareExchangeValueAsync<string>(
                        Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId), cancellationToken);
                if (stampReservation == null ||
                    !string.Equals(stored.ConcurrencyStamp, role.ConcurrencyStamp, StringComparison.Ordinal) ||
                    !string.Equals(stampReservation.Value, role.ConcurrencyStamp, StringComparison.Ordinal))
                {
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }

                writeSession.Delete(stored);
                // Deleting by index makes the delete fail if an update commits first.
                writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(stampReservation);

                var nameReservation = await writeSession.Advanced.ClusterTransaction
                    .GetCompareExchangeValueAsync<string>(
                        Conventions.RoleNameCompareExchangeKeyFor(NormalizedNameOf(stored)), cancellationToken);
                if (nameReservation?.Value == roleId)
                {
                    writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(nameReservation);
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
                var nameReservation = await writeSession.Advanced.ClusterTransaction
                    .GetCompareExchangeValueAsync<string>(
                        Conventions.RoleNameCompareExchangeKeyFor(NormalizedNameOf(role)), cancellationToken);
                if (nameReservation?.Value == roleId)
                {
                    writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(nameReservation);
                }

                var stampReservation = await writeSession.Advanced.ClusterTransaction
                    .GetCompareExchangeValueAsync<string>(
                        Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId), cancellationToken);
                if (stampReservation != null &&
                    !string.Equals(stampReservation.Value, role.ConcurrencyStamp, StringComparison.Ordinal))
                {
                    // A newer role with this ID (perhaps one whose document isn't visible yet): release nothing.
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }

                if (stampReservation != null)
                {
                    writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(stampReservation);
                }

                if (nameReservation?.Value == roleId || stampReservation != null)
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
                }
            }
        }

        await EvictFromRequestSessionAsync(roleId, CancellationToken.None);
        // The role is already deleted, so a cancelled request mustn't make this throw.
        await RemoveRoleFromUsersAsync(roleId, CancellationToken.None);
        return IdentityResult.Success;
    }

    /// <summary>
    /// Releases the name reservation and stamp value of a role whose document was removed outside the store, such as
    /// in the Studio, when you don't have a copy of it, and removes its ID from users.
    /// </summary>
    /// <remarks>
    /// Call it only for a role you know was removed: it scans every role name reservation. With a copy of the removed
    /// role, <see cref="DeleteAsync"/> does the same without scanning.
    /// </remarks>
    /// <returns>The number of values released.</returns>
    /// <exception cref="InvalidOperationException">The role still exists; delete it with <c>RoleManager.DeleteAsync</c>.</exception>
    public virtual async Task<int> ReleaseReservationsOfRemovedRoleAsync(string roleId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(roleId);

        // After the barrier, so a role created moments ago isn't taken for a removed one.
        if (await ClusterTransactionBarrier.ExistsAfterBarrierAsync(Store, DatabaseName, roleId, cancellationToken))
        {
            throw new InvalidOperationException($"Role '{roleId}' still exists; delete it with RoleManager.DeleteAsync.");
        }

        var released = await ReservationCleanup.ReleaseAsync(Store, DatabaseName, roleId,
            [Conventions.RoleNameReservationKeyPrefix], Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId),
            cancellationToken);
        _logger.LogInformation("Released {Count} values left by removed role {RoleId}", released, roleId);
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

    public virtual async Task<TRole?> FindByIdAsync(string roleId, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(roleId);
        return await _session.LoadIfExistsAsync<TRole>(roleId, cancellationToken);
    }

    /// <inheritdoc />
    /// <remarks>Reads the name reservation, then loads the role, so it never sees a stale index.</remarks>
    public virtual async Task<TRole?> FindByNameAsync(string normalizedRoleName, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRoleName);

        var roleId = await RoleLookup.FindRoleIdAsync(Store, DatabaseName, normalizedRoleName, cancellationToken);
        return roleId == null ? null : await _session.LoadIfExistsAsync<TRole>(roleId, cancellationToken);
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
        return reservation != null && !string.IsNullOrEmpty(reservation.Value) && reservation.Value != roleId;
    }

    /// <summary>
    /// Whether a name reservation held by someone else can be claimed: only an empty one. Claims are conditional on
    /// the reservation's index.
    /// </summary>
    /// <remarks>
    /// A reservation whose role can't be found is not free: a cluster-wide transaction's compare/exchange values can
    /// become visible before its documents, so the role may have been created a moment ago. Reservations of roles
    /// deleted outside the store are released by <see cref="DeleteAsync"/> with the deleted role's copy.
    /// </remarks>
    private static bool IsFree(CompareExchangeValue<string> reservation) => string.IsNullOrEmpty(reservation.Value);

    private static IdentityError DuplicateRoleId(string id, string? detail = null) => new()
    {
        Code = DuplicateRoleIdCode,
        Description = detail == null
            ? $"A role with ID '{id}' already exists."
            : $"The role ID '{id}' is still in use. {detail}"
    };

    /// <summary>The error code returned when a preset role ID couldn't be removed from users before the create.</summary>
    public const string RoleIdStillAssignedCode = "RoleIdStillAssigned";

    private static IdentityError RoleIdStillAssigned(string id) => new()
    {
        Code = RoleIdStillAssignedCode,
        Description =
            $"Users may still list the role ID '{id}' from a deleted role, and removing it from them failed; try again."
    };

    /// <summary>True if <paramref name="roleId"/> has a stamp value but no document, after the barrier.</summary>
    private async Task<bool> IsLeftoverOfRemovedRoleAsync(string roleId, CancellationToken cancellationToken)
    {
        var stamp = await Store.Operations.ForDatabase(DatabaseName).SendAsync(
            new GetCompareExchangeValueOperation<string>(Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId)),
            token: cancellationToken);
        return stamp != null &&
            !await ClusterTransactionBarrier.ExistsAfterBarrierAsync(Store, DatabaseName, roleId, cancellationToken);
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
                "Couldn't remove deleted role {RoleId} from users; creating a role with this ID removes it first",
                roleId);
        }
    }

    /// <summary>Removes <paramref name="roleId"/> from every user that lists it, ignoring case like document IDs.</summary>
    private async Task RemoveRoleFromUsersCoreAsync(string roleId, CancellationToken cancellationToken)
    {
        var collection = Store.Conventions.GetCollectionName(typeof(TUser)).Replace("'", "\\'");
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

        // Not allowing stale results, so users added to the role just before the delete are included.
        var operation = await Store.Operations.ForDatabase(DatabaseName).SendAsync(
            new PatchByQueryOperation(query,
                new QueryOperationOptions { StaleTimeout = MembershipCleanupStaleTimeout }),
            token: cancellationToken);
        await operation.WaitForCompletionAsync(cancellationToken);
    }

    /// <summary>Evicts whichever instance the request session tracks for <paramref name="roleId"/>.</summary>
    private async Task EvictFromRequestSessionAsync(string roleId, CancellationToken cancellationToken)
    {
        if (!_session.Advanced.IsLoaded(roleId))
        {
            return;
        }

        var tracked = await _session.LoadAsync<TRole>(roleId, cancellationToken);
        if (tracked != null)
        {
            _session.Advanced.Evict(tracked);
        }
    }

    /// <summary>False for names whose reservation key RavenDB would reject in a cluster-wide transaction.</summary>
    private static bool IsValidName(string normalizedName) => Conventions.CanReserve(normalizedName);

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
