using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Raven.Client.Documents;
using Raven.Client.Documents.Linq;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Raven.Client.Exceptions;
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

    /// <summary>
    /// How long removing a role's ID from users (after deleting a role, or before creating one with a preset ID)
    /// waits for the users index.
    /// </summary>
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
    /// fails, the role isn't created and <see cref="RoleIdStillAssignedCode"/> is returned. The ID is reserved first
    /// (a placeholder stamp value, released if the create fails), so that step can't strip a role another create
    /// commits with the same ID meanwhile. If the save fails with an exception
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

        // A role deleted earlier with this ID may have left it on users (its cleanup can fail), and those users
        // would get the new role. Remove it first, and don't create the role if that can't finish. Reserve the ID
        // before that, so the cleanup can't strip a role another create commits with this ID meanwhile.
        var stampKey = Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId);
        CompareExchangeValue<string>? pendingStamp = null;
        string? placeholder = null;
        if (presetId == null)
        {
            // The ID's stamp value is taken, unless it's one left by deleting a role that had none.
            pendingStamp = await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
            if (pendingStamp != null && pendingStamp.Value != Conventions.DeletedStampValue)
            {
                return IdentityResult.Failed(await DescribeIdConflictAsync(roleId, preset: false, cancellationToken));
            }
        }
        else
        {
            placeholder = await ReserveIdAsync(stampKey, cancellationToken);
            if (placeholder == null)
            {
                return IdentityResult.Failed(await DescribeIdConflictAsync(roleId, preset: true, cancellationToken));
            }

            try
            {
                await RemoveRoleFromUsersCoreAsync(presetId, cancellationToken);
            }
            catch (Exception e)
            {
                await ReleaseIdAsync(stampKey, placeholder);
                if (e is OperationCanceledException)
                {
                    throw;
                }

                _logger.LogWarning(e, "Couldn't remove role ID {RoleId} from users before creating a role with it",
                    presetId);
                return IdentityResult.Failed(RoleIdStillAssigned(presetId));
            }

            pendingStamp = await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
            if (pendingStamp?.Value != placeholder)
            {
                // Released meanwhile, for example by ReleaseReservationsOfRemovedRoleAsync.
                return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
            }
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

        if (pendingStamp != null)
        {
            // This create's placeholder, or a value left by deleting a role that had none; conditional on its index.
            pendingStamp.Value = role.ConcurrencyStamp;
        }
        else
        {
            // Fails if the value exists, such as one left by a role removed outside the store.
            writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(stampKey, role.ConcurrencyStamp);
        }

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (Exception e) when (IsConcurrencyConflict(e))
        {
            // Rejected as a whole, so nothing was saved; undo the in-memory changes.
            role.Id = presetId;
            role.ConcurrencyStamp = previousConcurrencyStamp;
            // Only this create's placeholder; ReleaseIdAsync leaves the value alone if it changed.
            await ReleaseIdAsync(stampKey, placeholder);

            _logger.LogInformation(e, "Role name {RoleName} or role {RoleId} is already taken", normalizedName, roleId);
            if (await IsNameHeldByAnotherAsync(nameKey, roleId: null, cancellationToken))
            {
                return IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(role.Name ?? normalizedName));
            }

            // The name is free, so the ID's stamp value may be taken: by another create, or by a role removed outside
            // the store whose values were never released.
            return IdentityResult.Failed(await DescribeIdConflictAsync(roleId, presetId != null, cancellationToken));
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

        var stampKey = Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId);
        var stored = await writeSession.LoadAsync<TRole>(roleId, cancellationToken);
        // Null for a role saved outside the store (such as seeded through a regular session); it gets one now, and
        // creating it is conditional too.
        var stampReservation = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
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
    /// Deletes the role with its name reservation and stamp value, then removes its ID from every
    /// <typeparamref name="TUser"/>, ignoring case. Each user is saved with a new stamp, so a save based on a copy
    /// loaded earlier fails instead of writing the ID back. That second step's failure is logged, not thrown:
    /// generated IDs aren't reused, and creating a role with a preset ID first removes that ID from users. A role
    /// without a stamp value (saved outside the store) leaves a <c>deleted</c> one, so an update racing the delete
    /// fails instead of writing the role back. Deleting a role that is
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
                if (!string.Equals(stored.ConcurrencyStamp, role.ConcurrencyStamp, StringComparison.Ordinal) ||
                    (stampReservation != null &&
                     !string.Equals(stampReservation.Value, role.ConcurrencyStamp, StringComparison.Ordinal)))
                {
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }

                if (stampReservation == null)
                {
                    // A role saved outside the store. Leave a "deleted" value, created conditionally: an update that
                    // also found no value then fails instead of writing the role back, whichever commits first.
                    writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(
                        Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId), Conventions.DeletedStampValue);
                }
                else
                {
                    // Deleting by index makes the delete fail if an update commits first.
                    writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(stampReservation);
                }

                writeSession.Delete(stored);

                if (RoleLookup.KeyOf(stored) is { } storedNameKey && IsValidName(storedNameKey))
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
                var ownsName = nameReservation != null && Conventions.SameId(nameReservation.Value, roleId);
                if (ownsName)
                {
                    writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(nameReservation!);
                }

                var stampReservation = await writeSession.Advanced.ClusterTransaction
                    .GetCompareExchangeValueAsync<string>(
                        Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId), cancellationToken);
                if (stampReservation?.Value == Conventions.DeletedStampValue)
                {
                    // Left by deleting a role without one; keep it (see Conventions.DeletedStampValue).
                    stampReservation = null;
                }
                else if (stampReservation != null &&
                    !string.Equals(stampReservation.Value, role.ConcurrencyStamp, StringComparison.Ordinal))
                {
                    // A newer role with this ID (perhaps one whose document isn't visible yet): release nothing.
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }

                if (stampReservation != null)
                {
                    writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(stampReservation);
                }

                if (ownsName || stampReservation != null)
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
        return await session.LoadAsync<TRole>(roleId, cancellationToken);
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
        return reservation != null && !string.IsNullOrEmpty(reservation.Value) && !Conventions.SameId(reservation.Value, roleId);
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
        using var session = Store.OpenAsyncSession(DatabaseName);
        var owner = await session.LoadAsync<TRole>(reservation.Value, cancellationToken);
        if (owner != null && string.Equals(RoleLookup.KeyOf(owner), reservation.Key, StringComparison.Ordinal))
        {
            return false;
        }

        _logger.LogInformation("Name reservation {CompareExchangeKey} is stale: role {RoleId} is gone or renamed",
            reservation.Key, reservation.Value);
        return true;
    }

    /// <summary>The prefix of the placeholder stamp value that reserves a preset ID while its create runs.</summary>
    private const string PendingStampPrefix = "pending:";

    /// <summary>
    /// Reserves a role ID by creating its stamp value with a placeholder (or taking over a <c>deleted</c> one), in its
    /// own transaction. Returns the placeholder, or null if the ID's stamp value is taken.
    /// </summary>
    private async Task<string?> ReserveIdAsync(string stampKey, CancellationToken cancellationToken)
    {
        var placeholder = PendingStampPrefix + Guid.NewGuid().ToString("N");
        using var session = OpenClusterWideSession();
        var existing = await session.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
        if (existing?.Value == Conventions.DeletedStampValue)
        {
            // Left by deleting a role that had no stamp value; conditional on its index.
            existing.Value = placeholder;
        }
        else if (existing != null)
        {
            return null;
        }
        else
        {
            session.Advanced.ClusterTransaction.CreateCompareExchangeValue(stampKey, placeholder);
        }

        try
        {
            await session.SaveChangesAsync(cancellationToken);
            return placeholder;
        }
        catch (Exception e) when (IsConcurrencyConflict(e))
        {
            return null;
        }
    }

    /// <summary>Deletes the ID's placeholder stamp value if it's still <paramref name="placeholder"/>.</summary>
    /// <remarks>Not cancellable: it undoes a reservation this store made.</remarks>
    private async Task ReleaseIdAsync(string stampKey, string? placeholder)
    {
        if (placeholder == null)
        {
            return;
        }

        try
        {
            var operations = Store.Operations.ForDatabase(DatabaseName);
            var value = await operations.SendAsync(new GetCompareExchangeValueOperation<string>(stampKey));
            if (value?.Value == placeholder)
            {
                await operations.SendAsync(new DeleteCompareExchangeValueOperation<string>(stampKey, value.Index));
            }
        }
        catch (Exception e)
        {
            _logger.LogWarning(e, "Couldn't release placeholder {CompareExchangeKey}", stampKey);
        }
    }

    /// <summary>A new document ID for <paramref name="role"/> from the store's conventions.</summary>
    private async Task<string> NewDocumentIdAsync(TRole role)
    {
        var id = await Store.Conventions.GenerateDocumentIdAsync(DatabaseName, role);
        if (string.IsNullOrWhiteSpace(id) || !Conventions.CanReserve(id))
        {
            throw new InvalidOperationException(
                $"The ID convention returned '{id}'. Role IDs must be complete and can't end in '/' or '|': " +
                "RavenDB doesn't accept such IDs in a cluster-wide transaction.");
        }

        return id;
    }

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

    /// <summary>
    /// The error for a create that failed with the name free: DuplicateRoleId if the ID's stamp value is taken
    /// (explaining a removed role's leftovers), else ConcurrencyFailure for a generated ID.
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

        if (stamp.Value?.StartsWith(PendingStampPrefix, StringComparison.Ordinal) == true)
        {
            return DuplicateRoleId(roleId,
                "Another create with this ID is in progress, or one was interrupted; if this persists, release it " +
                "with ReleaseReservationsOfRemovedRoleAsync.");
        }

        return await ClusterTransactionBarrier.ExistsAfterBarrierAsync(Store, DatabaseName, roleId, cancellationToken)
            ? DuplicateRoleId(roleId)
            : DuplicateRoleId(roleId,
                "It belonged to a role removed outside the store whose reservations are still held; release " +
                "them with DeleteAsync and a copy of the role, or with ReleaseReservationsOfRemovedRoleAsync.");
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

    private const int MembershipCleanupPageSize = 128;
    private const int MembershipCleanupAttempts = 3;

    /// <summary>Removes <paramref name="roleId"/> from every user that lists it, ignoring case like document IDs.</summary>
    /// <remarks>
    /// Each user is updated like <c>UserManager.UpdateAsync</c> would: a cluster-wide transaction conditional on the
    /// user's <c>userstamps/</c> value, with a new <c>ConcurrencyStamp</c>. So a save based on a copy loaded earlier
    /// fails with ConcurrencyFailure instead of writing the role's ID back. Waits for the users index, so users
    /// added to the role just before are included.
    /// </remarks>
    private async Task RemoveRoleFromUsersCoreAsync(string roleId, CancellationToken cancellationToken)
    {
        var done = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (true)
        {
            List<string> userIds;
            using (var query = Store.OpenAsyncSession(DatabaseName))
            {
                userIds = (await query.Query<TUser>()
                        .Customize(x => x.WaitForNonStaleResults(MembershipCleanupStaleTimeout))
                        .Where(u => u.Roles.Any(r => r == roleId))
                        .Select(u => u.Id)
                        .Take(MembershipCleanupPageSize)
                        .ToListAsync(cancellationToken))
                    .Where(id => id != null)
                    .Select(id => id!)
                    .ToList();
            }

            // A user the index still lists after it was updated (or who was skipped) would repeat forever.
            var pending = userIds.Where(done.Add).ToList();
            if (pending.Count == 0)
            {
                return;
            }

            foreach (var userId in pending)
            {
                await RemoveRoleFromUserAsync(userId, roleId, cancellationToken);
            }
        }
    }

    /// <summary>Removes <paramref name="roleId"/> from one user, retrying if the user changes meanwhile.</summary>
    private async Task RemoveRoleFromUserAsync(string userId, string roleId, CancellationToken cancellationToken)
    {
        var stampKey = Conventions.ConcurrencyStampCompareExchangeKeyFor(userId);
        for (var attempt = 1; ; attempt++)
        {
            using var session = OpenClusterWideSession();
            var user = await session.LoadAsync<TUser>(userId, cancellationToken);
            if (user == null || !user.Roles.Any(r => Conventions.SameId(r, roleId)))
            {
                return;
            }

            var stamp = await session.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
            if ((stamp == null || stamp.Value != user.ConcurrencyStamp) && attempt == 1)
            {
                // A write may have committed whose document this node hasn't applied yet: an update (writing this
                // copy would undo it) or, with no stamp value, a delete (creating one would write the user back).
                // Wait until it's applied, then start over.
                await ClusterTransactionBarrier.AwaitAsync(Store, DatabaseName, cancellationToken);
                continue;
            }

            user.GetRolesList().RemoveAll(r => Conventions.SameId(r, roleId));
            user.ConcurrencyStamp = Guid.NewGuid().ToString();
            if (stamp == null)
            {
                // A user saved before stamp values existed; creating it is conditional too.
                session.Advanced.ClusterTransaction.CreateCompareExchangeValue(stampKey, user.ConcurrencyStamp);
            }
            else
            {
                stamp.Value = user.ConcurrencyStamp;
            }

            try
            {
                await session.SaveChangesAsync(cancellationToken);
                return;
            }
            catch (Exception e) when (IsConcurrencyConflict(e) && attempt < MembershipCleanupAttempts)
            {
                _logger.LogDebug(e, "User {UserId} changed while removing role {RoleId}; retrying", userId, roleId);
            }
        }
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
