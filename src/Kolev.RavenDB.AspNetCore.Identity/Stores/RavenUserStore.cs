using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Raven.Client.Documents;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Raven.Client.Exceptions;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Models;
using Kolev.RavenDB.AspNetCore.Identity.ValueObjects;

namespace Kolev.RavenDB.AspNetCore.Identity.Stores;

public class RavenUserStore<TUser> :
    IUserStore<TUser>,
    IUserPasswordStore<TUser>,
    IUserLockoutStore<TUser>,
    IUserEmailStore<TUser>,
    IUserLoginStore<TUser>,
    IUserPhoneNumberStore<TUser>,
    IUserSecurityStampStore<TUser>,
    IUserClaimStore<TUser>,
    IUserTwoFactorStore<TUser>,
    IUserAuthenticatorKeyStore<TUser>,
    IUserTwoFactorRecoveryCodeStore<TUser>,
    IUserAuthenticationTokenStore<TUser>,
    IUserPasskeyStore<TUser>,
    IQueryableUserStore<TUser>
    where TUser : RavenIdentityUser, new()
{
    private bool _disposed;
    private readonly IAsyncDocumentSession _session;
    private readonly ILogger _logger;

    public RavenUserStore(IAsyncDocumentSession session, ILogger<RavenUserStore<TUser>> logger,
        IdentityErrorDescriber? describer = null)
    {
        _session = session;
        _logger = logger;
        ErrorDescriber = describer ?? new IdentityErrorDescriber();
    }

    /// <summary>
    /// Describes errors returned in <see cref="IdentityResult"/>s.
    /// </summary>
    public IdentityErrorDescriber ErrorDescriber { get; set; }

    /// <inheritdoc />
    /// <remarks>
    /// A RavenDB query on the request session, served by an auto index, so a user created, changed or deleted moments
    /// ago may be missing or out of date. Enumerate it with the async helpers in <c>Raven.Client.Documents</c>, such
    /// as <c>ToListAsync</c>; synchronous enumeration isn't supported on an async session. The server caps results
    /// that aren't paged, so page with <c>Skip</c> and <c>Take</c>.
    /// </remarks>
    public virtual IQueryable<TUser> Users
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _session.Query<TUser>();
        }
    }

    /// <summary>The request session, used for reads.</summary>
    protected IAsyncDocumentSession Session => _session;

    public void Dispose()
    {
        _disposed = true;
    }

    /// <inheritdoc />
    /// <remarks>Null until the user is stored. Must not throw: UserValidator compares IDs of new users.</remarks>
    public virtual Task<string> GetUserIdAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.Id!);
    }

    public virtual Task<string?> GetUserNameAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.UserName);
    }

    public virtual Task SetUserNameAsync(TUser user, string? userName, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.UserName = userName;
        return Task.CompletedTask;
    }

    public virtual Task<string?> GetNormalizedUserNameAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.UserName);
    }

    public virtual Task SetNormalizedUserNameAsync(TUser user, string? normalizedName,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.UserName = normalizedName?.ToLowerInvariant() ?? string.Empty;
        return Task.CompletedTask;
    }

    /// <summary>The error code returned when creating a user whose preset ID is already taken.</summary>
    public const string DuplicateUserIdCode = "DuplicateUserId";

    /// <summary>
    /// The error code returned when a user is saved with a passkey whose credential ID another user already has.
    /// </summary>
    public const string DuplicatePasskeyCode = "DuplicatePasskey";

    /// <summary>The error returned for a passkey that belongs to another user.</summary>
    protected virtual IdentityError DuplicatePasskey() => new()
    {
        Code = DuplicatePasskeyCode,
        Description = "This passkey is already registered to another user."
    };

    /// <inheritdoc />
    /// <remarks>
    /// Saves the user and its email, user name, login and passkey reservations in one cluster-wide transaction. A user
    /// without an email address gets no email reservation. If <see cref="RavenIdentityUser.Id"/> is already set,
    /// it is used as the document ID, and it can't end in <c>/</c> or <c>|</c> (an <see cref="ArgumentException"/>);
    /// otherwise the ID comes from the store's conventions. Either way, an existing document with that ID returns
    /// <see cref="DuplicateUserIdCode"/>. A reservation whose user no longer exists, or no longer has that value (for
    /// example after <c>@expires</c> or a change through a regular session), is taken over. An email address or user name
    /// ending in <c>/</c> or <c>|</c> returns InvalidEmail or InvalidUserName, because RavenDB doesn't accept
    /// reservation keys with those endings in a cluster-wide transaction. A reservation held by a document of another
    /// collection (another user type sharing the database) is never taken over. An instance whose type the store's
    /// conventions put in another collection than <typeparamref name="TUser"/>'s (a subclass, by default) throws
    /// <see cref="InvalidOperationException"/>, as the store couldn't find it; so does an update of one.
    /// </remarks>
    public virtual async Task<IdentityResult> CreateAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);

        var email = string.IsNullOrWhiteSpace(user.Email) ? (NormalizedEmail?)null : new NormalizedEmail(user.Email);
        var userName = string.IsNullOrWhiteSpace(user.UserName) ? user.Email : user.UserName.ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(userName))
        {
            throw new ArgumentException("The user needs a user name or an email address.", nameof(user));
        }

        if (email is { } checkedEmail && !Conventions.CanReserveEmail(checkedEmail.Value))
        {
            return IdentityResult.Failed(ErrorDescriber.InvalidEmail(user.Email));
        }

        if (!Conventions.CanReserveUserName(userName))
        {
            return IdentityResult.Failed(ErrorDescriber.InvalidUserName(user.UserName ?? userName));
        }

        ThrowIfNotInUserCollection(user);

        var presetId = string.IsNullOrWhiteSpace(user.Id) ? null : user.Id;
        if (presetId != null && !Conventions.CanUseUserId(presetId))
        {
            throw new ArgumentException($"The user ID '{presetId}' {Conventions.IdRequirement}.", nameof(user));
        }

        var emailKey = email is { } normalized ? Conventions.CompareExchangeKeyFor(normalized.Value) : null;
        var userNameKey = Conventions.UserNameCompareExchangeKeyFor(userName);
        var loginKeys = LoginKeysFor(user);
        var passkeyKeys = PasskeyKeysFor(user);

        var candidates = new List<(string Key, IdentityError Error)>();
        if (emailKey != null)
        {
            candidates.Add((emailKey, ErrorDescriber.DuplicateEmail(email!.Value.Value)));
        }

        candidates.Add((userNameKey, ErrorDescriber.DuplicateUserName(user.UserName ?? userName)));
        candidates.AddRange(loginKeys.Select(k => (k, ErrorDescriber.LoginAlreadyAssociated())));
        candidates.AddRange(passkeyKeys.Select(k => (k, DuplicatePasskey())));

        using var writeSession = OpenClusterWideSession();

        // Generate the ID now, so an ID from a custom convention gets the same checks as a preset one.
        var userId = presetId ?? await NewDocumentIdAsync(user);

        // Atomic guards are off, so storing over an existing document would silently replace it.
        if (await writeSession.Advanced.ExistsAsync(userId, cancellationToken))
        {
            return IdentityResult.Failed(DuplicateUserId(userId));
        }

        // Fail early on values another user holds. Claim empty placeholders (left by the old 3-step create) and stale
        // reservations, whose owner is gone or no longer has the value.
        var stampKey = Conventions.ConcurrencyStampCompareExchangeKeyFor(userId);
        var existing = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValuesAsync<string>(candidates.Select(c => c.Key).Append(stampKey).ToArray(),
                cancellationToken);
        var held = candidates
            .Where(c => existing.TryGetValue(c.Key, out var r) && r != null && !IsFree(r) && !Conventions.SameId(r.Value, userId))
            .ToList();
        if (held.Count > 0)
        {
            var stale = await StaleReservationKeysAsync(held.Select(c => existing[c.Key]!), cancellationToken);
            foreach (var (key, error) in held)
            {
                if (!stale.Contains(key))
                {
                    return IdentityResult.Failed(error);
                }
            }
        }

        // The ID's stamp value is taken, unless it's one left by deleting a user that had none.
        existing.TryGetValue(stampKey, out var existingStamp);
        if (existingStamp != null && existingStamp.Value != Conventions.DeletedStampValue)
        {
            return IdentityResult.Failed(await DescribeIdConflictAsync(userId, presetId != null, cancellationToken));
        }

        var previousUserName = user.UserName;
        var previousConcurrencyStamp = user.ConcurrencyStamp;
        user.UserName = userName;
        user.ConcurrencyStamp = Guid.NewGuid().ToString();

        await writeSession.StoreAsync(user, userId, cancellationToken);

        foreach (var (key, _) in candidates)
        {
            if (existing.TryGetValue(key, out var placeholder) && placeholder != null)
            {
                // Conditional on the index read above, like a create is conditional on the key not existing, so a
                // reservation taken or changed meanwhile makes the save fail.
                placeholder.Value = userId;
            }
            else
            {
                writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(key, userId);
            }
        }

        if (existingStamp != null)
        {
            // Left by deleting a user that had no stamp value; conditional on its index.
            existingStamp.Value = user.ConcurrencyStamp;
        }
        else
        {
            // Conditional on the key not existing, so a create that takes the ID meanwhile makes this save fail.
            writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(stampKey, user.ConcurrencyStamp);
        }

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (Exception e) when (IsConcurrencyConflict(e))
        {
            // The transaction is atomic and was rejected, so nothing was saved; undo the in-memory changes. Other
            // exceptions (a timeout, a dropped connection) leave them, because the save may have committed: a
            // retry with the same instance then returns DuplicateUserId instead of a duplicate-email error.
            user.Id = presetId;
            user.UserName = previousUserName;
            user.ConcurrencyStamp = previousConcurrencyStamp;

            _logger.LogInformation(e, "Email {Email}, user name {UserName}, a login or user ID {UserId} is already taken",
                email?.Value, userName, presetId);
            // Values pointing at this ID belong to a create that took it meanwhile: that's the ID conflict below.
            var error = await FindReservationConflictAsync(userId, cancellationToken, candidates.ToArray());
            if (error != null)
            {
                return IdentityResult.Failed(error);
            }

            // Nothing visible conflicts, so the ID's stamp value may be taken: by another create, or by a user removed
            // outside the store whose values were never released.
            return IdentityResult.Failed(await DescribeIdConflictAsync(userId, presetId != null, cancellationToken));
        }

        return IdentityResult.Success;
    }

    /// <summary>
    /// Throws if the store's conventions put <paramref name="user"/>'s type in another collection than
    /// <typeparamref name="TUser"/>'s, where the store, which reads and writes <typeparamref name="TUser"/>'s
    /// collection, couldn't find it.
    /// </summary>
    private void ThrowIfNotInUserCollection(TUser user)
    {
        var conventions = _session.Advanced.DocumentStore.Conventions;
        var collection = conventions.GetCollectionName(user.GetType());
        var expected = conventions.GetCollectionName(typeof(TUser));
        if (!string.Equals(collection, expected, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"A {user.GetType().Name} is saved in the '{collection}' collection, but this store reads users from " +
                $"'{expected}'. Register the stores for {user.GetType().Name}, or map it to '{expected}' with the " +
                "store's FindCollectionName convention.");
        }
    }

    private static IdentityError DuplicateUserId(string id, string? detail = null) => new()
    {
        Code = DuplicateUserIdCode,
        Description = detail == null
            ? $"A user with ID '{id}' already exists."
            : $"The user ID '{id}' is still in use. {detail}"
    };

    /// <summary>
    /// The error for a create that failed with no visible reservation conflict: DuplicateUserId if the ID's stamp
    /// value is taken (explaining a removed user's leftovers), else ConcurrencyFailure for a generated ID.
    /// </summary>
    private async Task<IdentityError> DescribeIdConflictAsync(string userId, bool preset,
        CancellationToken cancellationToken)
    {
        var store = _session.Advanced.DocumentStore;
        var stamp = await store.Operations.ForDatabase(DatabaseName).SendAsync(
            new GetCompareExchangeValueOperation<string>(Conventions.ConcurrencyStampCompareExchangeKeyFor(userId)),
            token: cancellationToken);
        if (stamp == null)
        {
            return preset ? DuplicateUserId(userId) : ErrorDescriber.ConcurrencyFailure();
        }

        return await ClusterTransactionBarrier.ExistsAfterBarrierAsync(store, DatabaseName, userId, cancellationToken)
            ? DuplicateUserId(userId)
            : DuplicateUserId(userId,
                "It belonged to a user removed outside the store whose reservations are still held; release " +
                "them with DeleteAsync and a copy of the user, or with ReleaseReservationsOfRemovedUserAsync.");
    }

    /// <summary>A new document ID for <paramref name="user"/> from the store's conventions.</summary>
    private async Task<string> NewDocumentIdAsync(TUser user)
    {
        var id = await _session.Advanced.DocumentStore.Conventions.GenerateDocumentIdAsync(DatabaseName, user);
        if (string.IsNullOrWhiteSpace(id) || !Conventions.CanUseUserId(id))
        {
            throw new InvalidOperationException(
                $"The ID convention returned '{id}'. A user ID must be complete, and {Conventions.IdRequirement}.");
        }

        return id;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Returns ConcurrencyFailure if the user was changed since it was loaded. Clearing the email address releases
    /// its reservation. Missing email and user name reservations are created, which backfills users saved outside the
    /// store. Changing the email address or user name to one ending in <c>/</c> or <c>|</c>, or too long for a
    /// reservation key, returns InvalidEmail or InvalidUserName, as in <see cref="CreateAsync"/>. On success or
    /// failure, the request session stops tracking the user, so a later save there can't write the rejected changes
    /// (or an old copy) without their reservations.
    /// </remarks>
    public virtual async Task<IdentityResult> UpdateAsync(TUser user, CancellationToken cancellationToken)
    {
        var result = await UpdateCoreAsync(user, cancellationToken);
        if (!result.Succeeded && !string.IsNullOrWhiteSpace(user.Id))
        {
            await EvictFromRequestSessionAsync(user.Id, CancellationToken.None);
        }

        return result;
    }

    private async Task<IdentityResult> UpdateCoreAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);

        if (string.IsNullOrWhiteSpace(user.UserName))
        {
            throw new ArgumentException("The user name can't be null or empty.", nameof(user));
        }

        if (string.IsNullOrWhiteSpace(user.Id))
        {
            throw new ArgumentException("The user can't have a null ID.", nameof(user));
        }

        ThrowIfNotInUserCollection(user);

        using var writeSession = OpenClusterWideSession();

        var stored = writeSession.InCollectionOf(await writeSession.LoadAsync<TUser>(user.Id, cancellationToken));
        if (stored == null || !string.Equals(stored.ConcurrencyStamp, user.ConcurrencyStamp, StringComparison.Ordinal))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        // The save is conditional on this value's index, which closes the gap between the check above and the
        // write. Null for users stored before stamp keys existed; creating it is conditional too.
        var stampKey = Conventions.ConcurrencyStampCompareExchangeKeyFor(user.Id);
        var stampReservation = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(stampKey, cancellationToken);
        // A "deleted" value with the document present: a user saved again outside the store after its delete (a
        // seeder, say). Treat it like a missing value; replacing it below is conditional on its index.
        var leftByDelete = stampReservation?.Value == Conventions.DeletedStampValue;
        if (stampReservation != null && !leftByDelete &&
            !string.Equals(stampReservation.Value, user.ConcurrencyStamp, StringComparison.Ordinal))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        // Without a stamp value, nothing shows a delete that committed but that this node hasn't applied yet; creating
        // the value would then write the user back. Check again once earlier cluster-wide transactions are applied.
        if ((stampReservation == null || leftByDelete) &&
            !await ClusterTransactionBarrier.ExistsAfterBarrierAsync(_session.Advanced.DocumentStore, DatabaseName,
                user.Id, cancellationToken))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        var previousConcurrencyStamp = user.ConcurrencyStamp;

        var oldEmail = string.IsNullOrWhiteSpace(stored.Email) ? (NormalizedEmail?)null : new NormalizedEmail(stored.Email);
        var newEmail = string.IsNullOrWhiteSpace(user.Email) ? (NormalizedEmail?)null : new NormalizedEmail(user.Email);
        var emailChanged = oldEmail != newEmail;
        if (emailChanged && newEmail is { } changedEmail && !Conventions.CanReserveEmail(changedEmail.Value))
        {
            return IdentityResult.Failed(ErrorDescriber.InvalidEmail(user.Email));
        }

        var oldUserName = stored.UserName;
        // Compare the reservation keys, not the names: OrdinalIgnoreCase and the keys' lowercasing disagree on some
        // characters, and a name seen as changed whose key isn't would release the reservation it keeps.
        var userNameChanged = string.IsNullOrWhiteSpace(oldUserName) ||
            !string.Equals(Conventions.UserNameCompareExchangeKeyFor(oldUserName),
                Conventions.UserNameCompareExchangeKeyFor(user.UserName), StringComparison.Ordinal);
        var canReserveUserName = Conventions.CanReserveUserName(user.UserName);
        if (userNameChanged && !canReserveUserName)
        {
            return IdentityResult.Failed(ErrorDescriber.InvalidUserName(user.UserName));
        }

        // Save the caller's instance instead, keeping the stored metadata (such as @expires or custom keys).
        var storedMetadata = DocumentMetadata.Capture(writeSession, stored);
        writeSession.Advanced.Evict(stored);

        var emailKey = newEmail is { } current ? Conventions.CompareExchangeKeyFor(current.Value) : null;
        var userNameKey = Conventions.UserNameCompareExchangeKeyFor(user.UserName);

        // Ensure the current email's reservation exists, like the user name's below; this backfills users saved
        // without one. A legacy email that can't be reserved (it ends in '/' or '|') is left without one.
        if (emailKey != null && Conventions.CanReserveEmail(newEmail!.Value.Value))
        {
            var emailReservation = await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(emailKey, cancellationToken);
            if (emailReservation == null)
            {
                writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(emailKey, user.Id);
            }
            else if (Conventions.SameId(emailReservation.Value, user.Id))
            {
                // Already ours.
            }
            else if (await IsClaimableAsync(emailReservation, cancellationToken))
            {
                // Claim it, conditional on its index.
                emailReservation.Value = user.Id;
            }
            else if (emailChanged)
            {
                return IdentityResult.Failed(ErrorDescriber.DuplicateEmail(newEmail.Value.Value));
            }
            else
            {
                // Legacy duplicate (predates reservations): log it, but don't block unrelated updates.
                _logger.LogWarning(
                    "User {UserId} shares email reservation {CompareExchangeKey} with {OwnerId}; this duplicate predates email reservations",
                    user.Id, emailKey, emailReservation.Value);
            }
        }
        else if (emailKey != null)
        {
            _logger.LogWarning("User {UserId} has email {Email}, which can't be reserved", user.Id, user.Email);
        }

        if (emailChanged && oldEmail is { } old)
        {
            await DeleteOwnedReservationAsync(writeSession, Conventions.CompareExchangeKeyFor(old.Value), user.Id,
                cancellationToken);
        }

        // Always ensure the reservation exists; this backfills legacy users. A legacy user name that can't be
        // reserved (it ends in '/' or '|') is left without one, so the user can still be updated.
        var userNameReservation = canReserveUserName
            ? await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValueAsync<string>(userNameKey, cancellationToken)
            : null;
        if (!canReserveUserName)
        {
            _logger.LogWarning("User {UserId} has user name {UserName}, which can't be reserved", user.Id,
                user.UserName);
        }
        else if (userNameReservation == null)
        {
            writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(userNameKey, user.Id);
        }
        else if (Conventions.SameId(userNameReservation.Value, user.Id))
        {
            // Already ours.
        }
        else if (await IsClaimableAsync(userNameReservation, cancellationToken))
        {
            userNameReservation.Value = user.Id;
        }
        else
        {
            if (userNameChanged)
            {
                return IdentityResult.Failed(ErrorDescriber.DuplicateUserName(user.UserName));
            }

            // Legacy duplicate (predates reservations): log it, but don't block unrelated updates.
            _logger.LogWarning(
                "User {UserId} shares user name reservation {CompareExchangeKey} with {OwnerId}; this duplicate predates user name reservations",
                user.Id, userNameKey, userNameReservation.Value);
        }

        if (userNameChanged && !string.IsNullOrWhiteSpace(oldUserName))
        {
            await DeleteOwnedReservationAsync(writeSession, Conventions.UserNameCompareExchangeKeyFor(oldUserName),
                user.Id, cancellationToken);
        }

        // Reserve current logins and passkeys (backfilling legacy logins) and release removed ones.
        var addedLoginKeys = LoginKeysFor(user).Except(LoginKeysFor(stored)).ToArray();
        var addedPasskeyKeys = PasskeyKeysFor(user).Except(PasskeyKeysFor(stored)).ToArray();
        if (!await SyncReservationsAsync(writeSession, user.Id, LoginKeysFor(stored), LoginKeysFor(user), "login",
                cancellationToken))
        {
            return IdentityResult.Failed(ErrorDescriber.LoginAlreadyAssociated());
        }

        if (!await SyncReservationsAsync(writeSession, user.Id, PasskeyKeysFor(stored), PasskeyKeysFor(user),
                "passkey", cancellationToken))
        {
            return IdentityResult.Failed(DuplicatePasskey());
        }

        user.ConcurrencyStamp = Guid.NewGuid().ToString();
        await writeSession.StoreAsync(user, user.Id, cancellationToken);

        DocumentMetadata.Restore(writeSession, user, storedMetadata);

        if (stampReservation == null)
        {
            writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(stampKey, user.ConcurrencyStamp);
        }
        else
        {
            stampReservation.Value = user.ConcurrencyStamp;
        }

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (Exception e) when (!IsConcurrencyConflict(e))
        {
            // A timeout or a dropped connection: the save may have committed. Keep the new stamp, which is right if it
            // did (a retry with this instance then succeeds), and evict the request session's copy in case.
            await EvictFromRequestSessionAsync(user.Id, CancellationToken.None);
            throw;
        }
        catch (Exception e)
        {
            // A conflict rejects the atomic transaction, so nothing was saved; undo the in-memory changes.
            user.ConcurrencyStamp = previousConcurrencyStamp;

            _logger.LogInformation(e, "Concurrency conflict updating user {UserId}", user.Id);

            var candidates = new List<(string, IdentityError)>();
            if (emailChanged && emailKey != null)
            {
                candidates.Add((emailKey, ErrorDescriber.DuplicateEmail(newEmail!.Value.Value)));
            }

            if (userNameChanged)
            {
                candidates.Add((userNameKey, ErrorDescriber.DuplicateUserName(user.UserName)));
            }

            candidates.AddRange(addedLoginKeys.Select(k => (k, ErrorDescriber.LoginAlreadyAssociated())));
            candidates.AddRange(addedPasskeyKeys.Select(k => (k, DuplicatePasskey())));

            return IdentityResult.Failed(
                await FindReservationConflictAsync(user.Id, cancellationToken, candidates.ToArray()) ??
                ErrorDescriber.ConcurrencyFailure());
        }

        // The request session's copy has an old snapshot; a later SaveChanges there would write it back.
        await EvictFromRequestSessionAsync(user.Id, cancellationToken);

        return IdentityResult.Success;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Deletes the user with its reservations and stamp value. If the document is already gone, for example because
    /// it was deleted outside the store, this releases the reservations the given copy lists (those that still point
    /// at its ID) and the stamp value, so its email, user name, logins, passkeys and ID can be used again. It first
    /// makes sure the document isn't just not visible yet, and returns ConcurrencyFailure if the user exists.
    /// Deleting a user without a stamp value (saved before they existed, or outside the store) leaves a
    /// <c>deleted</c> stamp value, so an update racing the delete fails instead of writing the user back; a new user
    /// with the ID takes it over. Reservations written after the existence check, by a user created again with the ID
    /// meanwhile, are left alone. If the save fails with an exception other than a conflict, the delete may have
    /// committed, so the request session stops tracking the user before the exception is rethrown.
    /// </remarks>
    public virtual async Task<IdentityResult> DeleteAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);

        if (string.IsNullOrWhiteSpace(user.Id))
        {
            throw new ArgumentException("The user can't have a null ID.", nameof(user));
        }

        using var writeSession = OpenClusterWideSession();

        var stored = writeSession.InCollectionOf(await writeSession.LoadAsync<TUser>(user.Id, cancellationToken));
        if (stored == null)
        {
            return await ReleaseLeftoversAsync(writeSession, user, cancellationToken);
        }

        if (!string.Equals(stored.ConcurrencyStamp, user.ConcurrencyStamp, StringComparison.Ordinal))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        // Deleting the stamp value by index makes the delete fail if an update commits first.
        var stampReservation = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(Conventions.ConcurrencyStampCompareExchangeKeyFor(user.Id!),
                cancellationToken);
        if (stampReservation == null)
        {
            // A user saved before stamp values existed, or outside the store. Leave a "deleted" value, created
            // conditionally: an update that also found no value then fails instead of writing the user back, whichever
            // commits first.
            writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(
                Conventions.ConcurrencyStampCompareExchangeKeyFor(user.Id!), Conventions.DeletedStampValue);
        }
        else if (stampReservation.Value == Conventions.DeletedStampValue)
        {
            // A user saved again outside the store after its delete; the document's stamp matched above. Delete the
            // value by index: an update that read it, and would replace it, then fails instead of writing the user
            // back. One that starts later finds no document.
            writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(stampReservation);
        }
        else if (!string.Equals(stampReservation.Value, user.ConcurrencyStamp, StringComparison.Ordinal))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }
        else
        {
            writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(stampReservation);
        }

        writeSession.Delete(stored);

        // Use stored values; the caller's copy may have unsaved changes.
        await DeleteOwnedReservationsAsync(writeSession, ReservationKeysOf(stored), user.Id!, cancellationToken);

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (Exception e) when (IsConcurrencyConflict(e))
        {
            _logger.LogInformation(e, "Concurrency conflict deleting user {UserId}", user.Id);
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }
        catch
        {
            // A timeout or a dropped connection: the delete may have committed, so evict the request session's copy.
            await EvictFromRequestSessionAsync(user.Id!, CancellationToken.None);
            throw;
        }

        // Otherwise the request session could write the deleted user back.
        await EvictFromRequestSessionAsync(user.Id!, cancellationToken);

        return IdentityResult.Success;
    }

    /// <summary>
    /// Releases the email, user name, login and passkey reservations and the stamp value of a user whose document was
    /// removed outside the store, such as by <c>@expires</c> or in the Studio, when you don't have a copy of it.
    /// </summary>
    /// <remarks>
    /// Call it only for a user you know was removed: it scans every reservation, so it's meant for maintenance, not
    /// for requests. To find the ID from an email address, read the <c>emails/{email}</c> compare/exchange value. With a
    /// copy of the removed user, <see cref="DeleteAsync"/> does the same without scanning.
    /// </remarks>
    /// <returns>The number of values released.</returns>
    /// <exception cref="InvalidOperationException">The user still exists; delete it with <c>UserManager.DeleteAsync</c>.</exception>
    public virtual async Task<int> ReleaseReservationsOfRemovedUserAsync(string userId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);

        // After the barrier, so a user created moments ago isn't taken for a removed one. Values written after it
        // belong to a user created again with this ID, and are left alone.
        var store = _session.Advanced.DocumentStore;
        var (exists, barrierIndex) =
            await ClusterTransactionBarrier.CheckExistsAfterBarrierAsync(store, DatabaseName, userId, cancellationToken);
        if (exists)
        {
            throw new InvalidOperationException($"User '{userId}' still exists; delete it with UserManager.DeleteAsync.");
        }

        var (released, _) = await ReservationCleanup.ReleaseAsync(store, DatabaseName, userId,
            [
                Conventions.EmailReservationKeyPrefix, Conventions.UserNameReservationKeyPrefix,
                Conventions.LoginReservationKeyPrefix, Conventions.PasskeyReservationKeyPrefix
            ],
            Conventions.ConcurrencyStampCompareExchangeKeyFor(userId), barrierIndex, cancellationToken);
        _logger.LogInformation("Released {Count} values left by removed user {UserId}", released, userId);
        return released;
    }

    /// <summary>Releases what a user deleted outside the store left behind, going by the caller's copy.</summary>
    private async Task<IdentityResult> ReleaseLeftoversAsync(IAsyncDocumentSession writeSession, TUser user,
        CancellationToken cancellationToken)
    {
        // The document may only look missing: a user created moments ago can have its reservations visible before
        // its document. Check again once every earlier cluster-wide transaction is applied. Values written after the
        // barrier belong to a user created again with this ID, and are left alone.
        var (exists, barrierIndex) = await ClusterTransactionBarrier.CheckExistsAfterBarrierAsync(
            _session.Advanced.DocumentStore, DatabaseName, user.Id!, cancellationToken);
        if (exists)
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        _logger.LogInformation("User {UserId} is already deleted; releasing its leftovers", user.Id);

        // A stamp value that doesn't match the caller's copy belongs to a newer user with this ID (perhaps one whose
        // document isn't visible yet), so release nothing.
        var stampReservation = await writeSession.Advanced.ClusterTransaction
            .GetCompareExchangeValueAsync<string>(Conventions.ConcurrencyStampCompareExchangeKeyFor(user.Id!),
                cancellationToken);
        // A "deleted" value was left by deleting a user without one; keep it (see Conventions.DeletedStampValue).
        if (stampReservation?.Value == Conventions.DeletedStampValue)
        {
            stampReservation = null;
        }
        else if (stampReservation != null &&
            (stampReservation.Index > barrierIndex ||
             !string.Equals(stampReservation.Value, user.ConcurrencyStamp, StringComparison.Ordinal)))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        await DeleteOwnedReservationsAsync(writeSession, ReservationKeysOf(user), user.Id!, cancellationToken,
            barrierIndex);

        if (stampReservation != null)
        {
            // By index, so the release fails if a new user with this ID commits first.
            writeSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(stampReservation);
        }

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (Exception e) when (IsConcurrencyConflict(e))
        {
            // Something changed them meanwhile, such as a new user with the same ID.
            _logger.LogInformation(e, "Leftovers of user {UserId} changed while releasing them", user.Id);
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }
        catch
        {
            await EvictFromRequestSessionAsync(user.Id!, CancellationToken.None);
            throw;
        }

        await EvictFromRequestSessionAsync(user.Id!, cancellationToken);
        return IdentityResult.Success;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Finds a user created by this store even after an earlier lookup in the same request recorded the ID as missing.
    /// </remarks>
    public virtual async Task<TUser?> FindByIdAsync(string userId, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentNullException.ThrowIfNull(userId);
        if (string.IsNullOrWhiteSpace(userId))
        {
            return null;
        }

        return await _session.LoadIfExistsAsync<TUser>(userId, cancellationToken);
    }

    public virtual async Task<TUser?> FindByNameAsync(string normalizedUserName, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);

        if (string.IsNullOrWhiteSpace(normalizedUserName))
        {
            return null;
        }

        var reservation = await _session.Advanced.DocumentStore.Operations
            .ForDatabase(DatabaseName)
            .SendAsync(new GetCompareExchangeValueOperation<string>(
                Conventions.UserNameCompareExchangeKeyFor(normalizedUserName)), token: cancellationToken);

        var userName = normalizedUserName.ToLowerInvariant();
        if (reservation != null && !string.IsNullOrEmpty(reservation.Value))
        {
            // The reservation can be stale if the user was changed through a regular session; trust the document.
            var owner = await _session.LoadIfExistsAsync<TUser>(reservation.Value, cancellationToken);
            if (owner != null && string.Equals(owner.UserName, userName, StringComparison.OrdinalIgnoreCase))
            {
                return owner;
            }
        }

        // Legacy users without a reservation; it's created on their next update. The index may still list a user
        // under a name they just changed from, so check the current document's name.
        var candidates = await _session.Query<TUser>()
            .Where(u => u.UserName == userName)
            .ToListAsync(cancellationToken);
        return candidates.FirstOrDefault(u => string.Equals(u.UserName, userName, StringComparison.OrdinalIgnoreCase));
    }

    public virtual Task SetPasswordHashAsync(TUser user, string? passwordHash, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);

        user.PasswordHash = passwordHash;
        return Task.CompletedTask;
    }

    public virtual Task<string?> GetPasswordHashAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.PasswordHash);
    }

    public virtual Task<bool> HasPasswordAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.PasswordHash != null);
    }

    public virtual Task<DateTimeOffset?> GetLockoutEndDateAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.LockoutEnd);
    }

    public virtual Task SetLockoutEndDateAsync(TUser user, DateTimeOffset? lockoutEnd,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.LockoutEnd = lockoutEnd;
        return Task.CompletedTask;
    }

    public virtual Task<int> IncrementAccessFailedCountAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.AccessFailedCount++;
        return Task.FromResult(user.AccessFailedCount);
    }

    public virtual Task ResetAccessFailedCountAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.AccessFailedCount = 0;
        return Task.CompletedTask;
    }

    public virtual Task<int> GetAccessFailedCountAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.AccessFailedCount);
    }

    public virtual Task<bool> GetLockoutEnabledAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.LockoutEnabled);
    }

    public virtual Task SetLockoutEnabledAsync(TUser user, bool enabled, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.LockoutEnabled = enabled;
        return Task.CompletedTask;
    }

    public virtual Task SetEmailAsync(TUser user, string? email, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        // Null clears the email address; the model stores that as an empty string.
        user.Email = email ?? string.Empty;
        return Task.CompletedTask;
    }

    public virtual Task<string?> GetEmailAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult<string?>(user.Email);
    }

    public virtual Task<bool> GetEmailConfirmedAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.EmailConfirmed);
    }

    public virtual Task SetEmailConfirmedAsync(TUser user, bool confirmed, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.EmailConfirmed = confirmed;
        return Task.CompletedTask;
    }

    public virtual async Task<TUser?> FindByEmailAsync(string normalizedEmail, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);

        if (string.IsNullOrWhiteSpace(normalizedEmail))
        {
            return null;
        }

        // Read the reservation rather than an index, which may be stale.
        var key = Conventions.CompareExchangeKeyFor(new NormalizedEmail(normalizedEmail).Value);
        var readResult = await _session.Advanced.DocumentStore.Operations
            .ForDatabase(DatabaseName)
            .SendAsync(new GetCompareExchangeValueOperation<string>(key), token: cancellationToken);

        var email = new NormalizedEmail(normalizedEmail).Value;

        // An empty value is a placeholder left by the old 3-step create.
        if (readResult != null && !string.IsNullOrEmpty(readResult.Value))
        {
            // The reservation can be stale if the user was changed through a regular session; trust the document.
            var owner = await _session.LoadIfExistsAsync<TUser>(readResult.Value, cancellationToken);
            if (owner != null && string.Equals(owner.Email, email, StringComparison.OrdinalIgnoreCase))
            {
                return owner;
            }
        }

        // Users without a reservation for this email, such as one changed through a regular session. The index may
        // still list a user under an email they changed from, so check the current document.
        var candidates = await _session.Query<TUser>()
            .Where(u => u.Email == email)
            .ToListAsync(cancellationToken);
        return candidates.FirstOrDefault(u => string.Equals(u.Email, email, StringComparison.OrdinalIgnoreCase));
    }

    public virtual Task<string?> GetNormalizedEmailAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult<string?>(user.Email);
    }

    public virtual Task SetNormalizedEmailAsync(TUser user, string? normalizedEmail,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.Email = normalizedEmail ?? string.Empty;
        return Task.CompletedTask;
    }

    public virtual Task AddLoginAsync(TUser user, UserLoginInfo login, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(login);

        user.Logins.Add(login);
        return Task.CompletedTask;
    }

    public virtual Task RemoveLoginAsync(TUser user, string loginProvider, string providerKey,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.Logins.RemoveAll(l => l.LoginProvider == loginProvider && l.ProviderKey == providerKey);
        return Task.CompletedTask;
    }

    public virtual Task<IList<UserLoginInfo>> GetLoginsAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult<IList<UserLoginInfo>>(user.Logins);
    }

    public virtual async Task<TUser?> FindByLoginAsync(string loginProvider, string providerKey,
        CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);

        if (string.IsNullOrEmpty(loginProvider) || string.IsNullOrEmpty(providerKey))
        {
            return null;
        }

        var reservation = await _session.Advanced.DocumentStore.Operations
            .ForDatabase(DatabaseName)
            .SendAsync(new GetCompareExchangeValueOperation<string>(
                Conventions.LoginCompareExchangeKeyFor(loginProvider, providerKey)), token: cancellationToken);

        if (reservation != null && !string.IsNullOrEmpty(reservation.Value))
        {
            // A login must never sign in a user who no longer has it, for example after it was removed through a
            // regular session; then fall through to the exact match below.
            var owner = await _session.LoadIfExistsAsync<TUser>(reservation.Value, cancellationToken);
            if (owner != null && HasLogin(owner, loginProvider, providerKey))
            {
                return owner;
            }
        }

        // Legacy logins without a reservation. Auto-indexes can't match two fields of one item and ignore case,
        // so query by key and match exactly here.
        var candidates = await _session.Query<TUser>()
            .Where(u => u.Logins.Any(l => l.ProviderKey == providerKey))
            .ToListAsync(cancellationToken);

        return candidates.FirstOrDefault(u => HasLogin(u, loginProvider, providerKey));
    }

    private static bool HasLogin(TUser user, string loginProvider, string providerKey) =>
        user.Logins.Any(l =>
            string.Equals(l.LoginProvider, loginProvider, StringComparison.Ordinal) &&
            string.Equals(l.ProviderKey, providerKey, StringComparison.Ordinal));

    private static string[] LoginKeysFor(TUser user) =>
        user.Logins
            // A malformed entry (saved outside the store) has no key, and mustn't block writes to the user.
            .Where(l => l != null && !string.IsNullOrEmpty(l.LoginProvider) && !string.IsNullOrEmpty(l.ProviderKey))
            .Select(l => Conventions.LoginCompareExchangeKeyFor(l.LoginProvider, l.ProviderKey))
            .Distinct()
            .ToArray();

    private static string[] PasskeyKeysFor(TUser user) =>
        (user.Passkeys ?? [])
            .Where(p => p?.CredentialId is { Length: > 0 })
            .Select(p => Conventions.PasskeyCompareExchangeKeyFor(p.CredentialId))
            .Distinct()
            .ToArray();

    /// <summary>
    /// Reserves <paramref name="currentKeys"/> for the user (claiming empty placeholders) and releases the stored
    /// keys no longer in use. Returns false if a newly added key belongs to another user.
    /// </summary>
    private async Task<bool> SyncReservationsAsync(IAsyncDocumentSession writeSession, string userId,
        string[] storedKeys, string[] currentKeys, string kind, CancellationToken cancellationToken)
    {
        if (currentKeys.Length > 0)
        {
            var reservations = await writeSession.Advanced.ClusterTransaction
                .GetCompareExchangeValuesAsync<string>(currentKeys, cancellationToken);

            foreach (var key in currentKeys)
            {
                reservations.TryGetValue(key, out var reservation);
                if (reservation == null)
                {
                    writeSession.Advanced.ClusterTransaction.CreateCompareExchangeValue(key, userId);
                }
                else if (Conventions.SameId(reservation.Value, userId))
                {
                    // Already ours.
                }
                else if (await IsClaimableAsync(reservation, cancellationToken))
                {
                    reservation.Value = userId;
                }
                else
                {
                    if (!storedKeys.Contains(key))
                    {
                        return false;
                    }

                    // Legacy duplicate (predates reservations): log it, but don't block unrelated updates.
                    _logger.LogWarning(
                        "User {UserId} shares {Kind} reservation {CompareExchangeKey} with {OwnerId}; this duplicate predates {Kind} reservations",
                        userId, kind, key, reservation.Value, kind);
                }
            }
        }

        await DeleteOwnedReservationsAsync(writeSession, storedKeys.Except(currentKeys), userId, cancellationToken);

        return true;
    }

    public virtual Task SetSecurityStampAsync(TUser user, string stamp, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.SecurityStamp = stamp;
        return Task.CompletedTask;
    }

    public virtual Task<string?> GetSecurityStampAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.SecurityStamp);
    }

    public virtual Task<IList<Claim>> GetClaimsAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult<IList<Claim>>(user.Claims.Select(c => c.ToClaim()).ToList());
    }

    public virtual Task AddClaimsAsync(TUser user, IEnumerable<Claim> claims, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(claims);

        user.Claims.AddRange(claims.Select(RavenIdentityUserClaim.FromClaim));
        return Task.CompletedTask;
    }

    public virtual Task ReplaceClaimAsync(TUser user, Claim claim, Claim newClaim, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(claim);
        ArgumentNullException.ThrowIfNull(newClaim);

        foreach (var stored in user.Claims.Where(c => c.Matches(claim)))
        {
            stored.Type = newClaim.Type;
            stored.Value = newClaim.Value;
        }

        return Task.CompletedTask;
    }

    public virtual Task RemoveClaimsAsync(TUser user, IEnumerable<Claim> claims, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(claims);

        var toRemove = claims.ToList();
        user.Claims.RemoveAll(c => toRemove.Any(c.Matches));
        return Task.CompletedTask;
    }

    /// <remarks>Uses an index, so very recent changes may be missing.</remarks>
    public virtual async Task<IList<TUser>> GetUsersForClaimAsync(Claim claim, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentNullException.ThrowIfNull(claim);

        // Auto-indexes can't match two fields of one item, so query by value and match exactly here.
        var claimValue = claim.Value;
        var candidates = await _session.Query<TUser>()
            .Where(u => u.Claims.Any(c => c.Value == claimValue))
            .ToListAsync(cancellationToken);

        return candidates.Where(u => u.Claims.Any(c => c.Matches(claim))).ToList();
    }

    // Two-factor authentication. Like the other setters, these change the user in memory; UserManager then saves
    // it with UpdateAsync, so the change gets the userstamps/ concurrency check.

    public virtual Task SetTwoFactorEnabledAsync(TUser user, bool enabled, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.TwoFactorEnabled = enabled;
        return Task.CompletedTask;
    }

    public virtual Task<bool> GetTwoFactorEnabledAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.TwoFactorEnabled);
    }

    public virtual Task SetAuthenticatorKeyAsync(TUser user, string key, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.TwoFactorAuthenticatorKey = key;
        return Task.CompletedTask;
    }

    public virtual Task<string?> GetAuthenticatorKeyAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.TwoFactorAuthenticatorKey);
    }

    public virtual Task ReplaceCodesAsync(TUser user, IEnumerable<string> recoveryCodes,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(recoveryCodes);
        user.TwoFactorRecoveryCodes = recoveryCodes.ToList();
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Removes the code in memory; <c>UserManager.RedeemTwoFactorRecoveryCodeAsync</c> then saves the user. Of two
    /// requests redeeming the same code from copies loaded before either saved, the second save fails with
    /// ConcurrencyFailure, so a code can't be used twice.
    /// </remarks>
    public virtual Task<bool> RedeemCodeAsync(TUser user, string code, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(code);
        // Matches EF Core Identity: exact, ordinal comparison.
        return Task.FromResult(user.TwoFactorRecoveryCodes?.Remove(code) ?? false);
    }

    public virtual Task<int> CountCodesAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.TwoFactorRecoveryCodes?.Count ?? 0);
    }

    // Authentication tokens, such as an external provider's access and refresh tokens. Stored on the user and
    // saved by UpdateAsync, which UserManager calls after each change.

    /// <inheritdoc />
    /// <remarks>Replaces the value of a token with the same provider and name (ordinal), or adds the token.</remarks>
    public virtual Task SetTokenAsync(TUser user, string loginProvider, string name, string? value,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(loginProvider);
        ArgumentNullException.ThrowIfNull(name);

        user.Tokens ??= [];
        var token = FindToken(user, loginProvider, name);
        if (token == null)
        {
            user.Tokens.Add(new IdentityUserAuthToken
            {
                UserId = user.Id ?? string.Empty,
                LoginProvider = loginProvider,
                Name = name,
                Value = value
            });
        }
        else
        {
            token.Value = value;
        }

        return Task.CompletedTask;
    }

    public virtual Task RemoveTokenAsync(TUser user, string loginProvider, string name,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(loginProvider);
        ArgumentNullException.ThrowIfNull(name);
        user.Tokens?.RemoveAll(t => IsToken(t, loginProvider, name));
        return Task.CompletedTask;
    }

    public virtual Task<string?> GetTokenAsync(TUser user, string loginProvider, string name,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(loginProvider);
        ArgumentNullException.ThrowIfNull(name);
        return Task.FromResult(FindToken(user, loginProvider, name)?.Value);
    }

    private static IdentityUserAuthToken? FindToken(TUser user, string loginProvider, string name) =>
        user.Tokens?.FirstOrDefault(t => IsToken(t, loginProvider, name));

    private static bool IsToken(IdentityUserAuthToken token, string loginProvider, string name) =>
        string.Equals(token.LoginProvider, loginProvider, StringComparison.Ordinal) &&
        string.Equals(token.Name, name, StringComparison.Ordinal);

    // Passkeys. Like the other setters, these change the user in memory; UserManager then saves it with
    // UpdateAsync, which reserves added credential IDs and releases removed ones.

    /// <inheritdoc />
    /// <remarks>
    /// Replaces the passkey with the same credential ID, or adds it. Saving a user with a credential ID that another
    /// user has fails with <see cref="DuplicatePasskeyCode"/>.
    /// </remarks>
    public virtual Task AddOrUpdatePasskeyAsync(TUser user, UserPasskeyInfo passkey,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(passkey);

        user.Passkeys ??= [];
        var stored = RavenIdentityUserPasskey.FromInfo(passkey);
        var index = user.Passkeys.FindIndex(p => p.Matches(passkey.CredentialId));
        if (index < 0)
        {
            user.Passkeys.Add(stored);
        }
        else
        {
            user.Passkeys[index] = stored;
        }

        return Task.CompletedTask;
    }

    public virtual Task<IList<UserPasskeyInfo>> GetPasskeysAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult<IList<UserPasskeyInfo>>((user.Passkeys ?? []).Select(p => p.ToInfo()).ToList());
    }

    /// <inheritdoc />
    /// <remarks>Reads the <c>passkeys/</c> reservation, then loads the user, so it never sees a stale index.</remarks>
    public virtual async Task<TUser?> FindByPasskeyIdAsync(byte[] credentialId, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentNullException.ThrowIfNull(credentialId);

        var reservation = await _session.Advanced.DocumentStore.Operations
            .ForDatabase(DatabaseName)
            .SendAsync(new GetCompareExchangeValueOperation<string>(
                Conventions.PasskeyCompareExchangeKeyFor(credentialId)), token: cancellationToken);
        if (reservation == null || string.IsNullOrEmpty(reservation.Value))
        {
            return null;
        }

        var user = await _session.LoadIfExistsAsync<TUser>(reservation.Value, cancellationToken);
        // The reservation and the user are saved together, but check anyway, as a passkey must never sign in the
        // wrong user.
        return user?.Passkeys?.Any(p => p.Matches(credentialId)) == true ? user : null;
    }

    public virtual Task<UserPasskeyInfo?> FindPasskeyAsync(TUser user, byte[] credentialId,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(credentialId);
        return Task.FromResult(user.Passkeys?.FirstOrDefault(p => p.Matches(credentialId))?.ToInfo());
    }

    public virtual Task RemovePasskeyAsync(TUser user, byte[] credentialId, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentNullException.ThrowIfNull(credentialId);
        user.Passkeys?.RemoveAll(p => p.Matches(credentialId));
        return Task.CompletedTask;
    }

    protected void ThrowIfNullDisposedCancelled(TUser user, CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(user);
        token.ThrowIfCancellationRequested();
    }

    protected void ThrowIfDisposedOrCancelled(CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        token.ThrowIfCancellationRequested();
    }

    /// <summary>The request session's database; all store operations target it.</summary>
    protected string DatabaseName =>
        (_session as InMemoryDocumentSessionOperations)?.DatabaseName ?? _session.Advanced.DocumentStore.Database;

    /// <summary>Opens a cluster-wide session for writes on the request session's database.</summary>
    /// <remarks>
    /// Atomic guards are off so apps can still save users through regular sessions. Reservations, and the
    /// per-user stamp key (<see cref="Conventions.ConcurrencyStampCompareExchangeKeyFor"/>) that holds
    /// <see cref="RavenIdentityUser.ConcurrencyStamp"/>, cover what they would protect. Writes made through a
    /// regular session aren't checked against them.
    /// </remarks>
    protected virtual IAsyncDocumentSession OpenClusterWideSession() =>
        _session.Advanced.DocumentStore.OpenAsyncSession(new SessionOptions
        {
            Database = DatabaseName,
            TransactionMode = TransactionMode.ClusterWide,
            DisableAtomicDocumentWritesInClusterWideTransaction = true
        });

    /// <summary>Evicts whichever instance the request session tracks for <paramref name="userId"/>.</summary>
    /// <remarks>The tracked instance may not be the caller's, so it is looked up by ID (no server request).</remarks>
    /// <remarks>Whatever type the session tracks it as, so it never throws after a write committed.</remarks>
    private Task EvictFromRequestSessionAsync(string userId, CancellationToken cancellationToken)
    {
        _session.EvictTracked(userId);
        return Task.CompletedTask;
    }

    private static bool IsConcurrencyConflict(Exception e) =>
        e is ConcurrencyException or ClusterTransactionConcurrencyException;

    /// <summary>Queues deleting a reservation if it belongs to <paramref name="userId"/> or is an empty placeholder.</summary>
    private Task DeleteOwnedReservationAsync(IAsyncDocumentSession clusterSession, string key,
        string userId, CancellationToken cancellationToken) =>
        DeleteOwnedReservationsAsync(clusterSession, [key], userId, cancellationToken);

    /// <summary>
    /// Queues the deletion of each of <paramref name="keys"/> that is empty or points at <paramref name="userId"/>,
    /// reading them in one request (a session allows 30 by default). Values written after raft index
    /// <paramref name="maxIndex"/> (a barrier's) are left alone.
    /// </summary>
    private async Task DeleteOwnedReservationsAsync(IAsyncDocumentSession clusterSession, IEnumerable<string> keys,
        string userId, CancellationToken cancellationToken, long maxIndex = long.MaxValue)
    {
        var keyArray = keys.Distinct().ToArray();
        if (keyArray.Length == 0)
        {
            return;
        }

        var reservations = await clusterSession.Advanced.ClusterTransaction
            .GetCompareExchangeValuesAsync<string>(keyArray, cancellationToken);
        foreach (var key in keyArray)
        {
            if (!reservations.TryGetValue(key, out var reservation) || reservation == null)
            {
                // Expected for legacy users.
                _logger.LogDebug("No reservation {CompareExchangeKey} found for user {UserId}", key, userId);
                continue;
            }

            if (!string.IsNullOrEmpty(reservation.Value) && !Conventions.SameId(reservation.Value, userId))
            {
                _logger.LogWarning(
                    "Reservation {CompareExchangeKey} belongs to {OwnerId}, not {UserId}; leaving it in place",
                    key, reservation.Value, userId);
                continue;
            }

            if (reservation.Index > maxIndex)
            {
                _logger.LogInformation(
                    "Reservation {CompareExchangeKey} was written after the barrier, by a new user {UserId}; leaving it in place",
                    key, userId);
                continue;
            }

            clusterSession.Advanced.ClusterTransaction.DeleteCompareExchangeValue(reservation);
        }
    }

    /// <summary>The reservation keys for <paramref name="user"/>'s current values, skipping ones that can't exist.</summary>
    private static HashSet<string> ReservationKeysOf(TUser user)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(user.Email))
        {
            keys.Add(Conventions.CompareExchangeKeyFor(new NormalizedEmail(user.Email).Value));
        }

        if (!string.IsNullOrWhiteSpace(user.UserName))
        {
            keys.Add(Conventions.UserNameCompareExchangeKeyFor(user.UserName));
        }

        keys.UnionWith(LoginKeysFor(user));
        keys.UnionWith(PasskeyKeysFor(user));
        keys.RemoveWhere(k => !Conventions.CanUseKey(k));
        return keys;
    }

    /// <summary>Whether a reservation held by someone else can be claimed; see <see cref="StaleReservationKeysAsync"/>.</summary>
    private async Task<bool> IsClaimableAsync(CompareExchangeValue<string> reservation,
        CancellationToken cancellationToken) =>
        IsFree(reservation) || (await StaleReservationKeysAsync([reservation], cancellationToken)).Contains(reservation.Key);

    /// <summary>
    /// The keys of <paramref name="reservations"/> whose owner no longer exists or no longer has the value.
    /// </summary>
    /// <remarks>
    /// The reservations must have been read before this is called. A cluster-wide transaction's compare/exchange
    /// values can be visible before its documents, so the owners are loaded only after
    /// <see cref="ClusterTransactionBarrier"/>: any owner that committed before the reservations were read is then
    /// visible. Claims are conditional on the index read, so a reservation that changes meanwhile fails the save.
    /// </remarks>
    private async Task<HashSet<string>> StaleReservationKeysAsync(IEnumerable<CompareExchangeValue<string>> reservations,
        CancellationToken cancellationToken)
    {
        var held = reservations.Where(r => !IsFree(r)).ToList();
        var stale = new HashSet<string>(StringComparer.Ordinal);
        if (held.Count == 0)
        {
            return stale;
        }

        var store = _session.Advanced.DocumentStore;
        await ClusterTransactionBarrier.AwaitAsync(store, DatabaseName, cancellationToken);
        var (owners, foreign) = await SessionExtensions.LoadOwnersAsync<TUser>(store, DatabaseName,
            held.Select(r => r.Value), cancellationToken);
        foreach (var reservation in held)
        {
            if (foreign.Contains(reservation.Value))
            {
                // Another user type in the same database (reservation keys don't name the type); it isn't ours to
                // check, so it stays held.
                continue;
            }

            var owner = owners.FirstOrDefault(o => Conventions.SameId(o.Key, reservation.Value)).Value;
            if (owner == null || !ReservationKeysOf(owner).Contains(reservation.Key))
            {
                _logger.LogInformation(
                    "Reservation {CompareExchangeKey} is stale: {OwnerId} is gone or no longer has the value",
                    reservation.Key, reservation.Value);
                stale.Add(reservation.Key);
            }
        }

        return stale;
    }

    /// <summary>
    /// The error of the first candidate another user now holds, or null if none is held, so the caller decides what
    /// an unexplained conflict means.
    /// </summary>
    private async Task<IdentityError?> FindReservationConflictAsync(string? userId,
        CancellationToken cancellationToken, params (string Key, IdentityError Error)[] candidates)
    {
        var operations = _session.Advanced.DocumentStore.Operations.ForDatabase(DatabaseName);
        var held = new List<(CompareExchangeValue<string> Reservation, IdentityError Error)>();
        foreach (var (key, error) in candidates)
        {
            var reservation = await operations.SendAsync(new GetCompareExchangeValueOperation<string>(key),
                token: cancellationToken);
            // An empty value is a placeholder, which nobody owns.
            if (reservation != null && !string.IsNullOrEmpty(reservation.Value) && !Conventions.SameId(reservation.Value, userId))
            {
                held.Add((reservation, error));
            }
        }

        if (held.Count == 0)
        {
            return null;
        }

        // A stale reservation (its owner is gone or no longer has the value) isn't a conflict: the failed save had
        // claimed it, so something else made the save fail.
        var stale = await StaleReservationKeysAsync(held.Select(h => h.Reservation), cancellationToken);
        return held.FirstOrDefault(h => !stale.Contains(h.Reservation.Key)).Error;
    }

    /// <summary>
    /// True for an empty placeholder left by the old 3-step create, which nobody owns. A reservation with an owner can
    /// still be claimed if it's stale; see <see cref="StaleReservationKeysAsync"/>.
    /// </summary>
    private static bool IsFree(CompareExchangeValue<string> reservation) => string.IsNullOrEmpty(reservation.Value);

    public virtual Task SetPhoneNumberAsync(TUser user, string? phoneNumber, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.PhoneNumber = phoneNumber;
        return Task.CompletedTask;
    }

    public virtual Task<string?> GetPhoneNumberAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.PhoneNumber);
    }

    public virtual Task<bool> GetPhoneNumberConfirmedAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        return Task.FromResult(user.PhoneNumberConfirmed);
    }

    public virtual Task SetPhoneNumberConfirmedAsync(TUser user, bool confirmed, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        user.PhoneNumberConfirmed = confirmed;
        return Task.CompletedTask;
    }
}