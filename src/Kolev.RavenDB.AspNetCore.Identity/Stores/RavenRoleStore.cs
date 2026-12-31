using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Raven.Client.Documents;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Queries;
using Raven.Client.Documents.Session;
using Raven.Client.Exceptions;
using Parameters = Raven.Client.Parameters;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Models;

namespace Kolev.RavenDB.AspNetCore.Identity.Stores;

/// <summary>Stores <typeparamref name="TRole"/> documents for <see cref="RoleManager{TRole}"/>.</summary>
/// <typeparam name="TRole">The role type.</typeparam>
/// <typeparam name="TUser">The user type; deleting a role removes it from these users.</typeparam>
/// <remarks>
/// Reads use the request session. Create, update and delete open their own session and commit immediately. Each
/// write is conditional on the document's change vector, so a write based on an outdated copy fails with
/// ConcurrencyFailure.
/// </remarks>
public class RavenRoleStore<TRole, TUser> : IRoleStore<TRole>
    where TRole : RavenIdentityRole, new()
    where TUser : RavenIdentityUser
{
    /// <summary>The error code returned when an update would change a role's normalized name.</summary>
    public const string RoleRenameNotSupportedCode = "RoleRenameNotSupported";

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

    /// <summary>How long deleting a role waits for the users index to catch up before removing the role from users.</summary>
    public TimeSpan MembershipCleanupStaleTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public void Dispose()
    {
        _disposed = true;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Sets <see cref="RavenIdentityRole.Id"/> from the normalized name, replacing any value it had. A name ending in
    /// <c>/</c> or <c>|</c> returns InvalidRoleName, because RavenDB would generate a different ID for it. If the save
    /// fails with an exception, the new ID and stamp stay on the role, because the save may have committed; a retry
    /// then returns DuplicateRoleName if it did.
    /// </remarks>
    public virtual async Task<IdentityResult> CreateAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var normalizedName = NormalizedNameOf(role);

        if (normalizedName.EndsWith('/') || normalizedName.EndsWith('|'))
        {
            return IdentityResult.Failed(ErrorDescriber.InvalidRoleName(role.Name ?? normalizedName));
        }

        var previousId = role.Id;
        var previousConcurrencyStamp = role.ConcurrencyStamp;
        role.Id = Conventions.RoleIdFor<TRole>(normalizedName, Store);
        role.ConcurrencyStamp = Guid.NewGuid().ToString();

        using var writeSession = OpenWriteSession();
        // An empty change vector means the document must not exist yet.
        await writeSession.StoreAsync(role, string.Empty, role.Id, cancellationToken);

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (ConcurrencyException e)
        {
            // Nothing was saved, so undo the in-memory changes.
            var attemptedId = role.Id;
            role.Id = previousId;
            role.ConcurrencyStamp = previousConcurrencyStamp;
            _logger.LogInformation(e, "Role {RoleId} already exists", attemptedId);
            return IdentityResult.Failed(ErrorDescriber.DuplicateRoleName(role.Name ?? normalizedName));
        }

        return IdentityResult.Success;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Fails with <see cref="RoleRenameNotSupportedCode"/> if the normalized name changed, because the document ID
    /// is derived from it. Changing only the display name's case is allowed.
    /// </remarks>
    public virtual async Task<IdentityResult> UpdateAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var roleId = IdOf(role);

        if (!string.Equals(Conventions.RoleIdFor<TRole>(NormalizedNameOf(role), Store), roleId,
                StringComparison.OrdinalIgnoreCase))
        {
            return IdentityResult.Failed(new IdentityError
            {
                Code = RoleRenameNotSupportedCode,
                Description = "A role's name can't change after it is created. Create a new role and move its users."
            });
        }

        using var writeSession = OpenWriteSession();
        var stored = await writeSession.LoadAsync<TRole>(roleId, cancellationToken);
        if (stored == null || !string.Equals(stored.ConcurrencyStamp, role.ConcurrencyStamp, StringComparison.Ordinal))
        {
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        // Save the caller's instance, conditional on the version just checked.
        var changeVector = writeSession.Advanced.GetChangeVectorFor(stored);
        var metadata = DocumentMetadata.Capture(writeSession, stored);
        writeSession.Advanced.Evict(stored);

        var previousConcurrencyStamp = role.ConcurrencyStamp;
        role.ConcurrencyStamp = Guid.NewGuid().ToString();
        await writeSession.StoreAsync(role, changeVector, roleId, cancellationToken);
        DocumentMetadata.Restore(writeSession, role, metadata);

        try
        {
            await writeSession.SaveChangesAsync(cancellationToken);
        }
        catch (ConcurrencyException e)
        {
            role.ConcurrencyStamp = previousConcurrencyStamp;
            _logger.LogInformation(e, "Concurrency conflict updating role {RoleId}", roleId);
            return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
        }

        await EvictFromRequestSessionAsync(roleId, cancellationToken);
        return IdentityResult.Success;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Then removes the role from every <typeparamref name="TUser"/> that has it, so recreating a role with the same
    /// name doesn't give those users their membership back. That second step doesn't change the users'
    /// <see cref="RavenIdentityUser.ConcurrencyStamp"/>. If it fails (for example, the users index stays stale past
    /// <see cref="MembershipCleanupStaleTimeout"/>), the exception propagates with the role already deleted; calling
    /// DeleteAsync again runs the cleanup again and returns Success.
    /// </remarks>
    public virtual async Task<IdentityResult> DeleteAsync(TRole role, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(role, cancellationToken);
        var roleId = IdOf(role);
        // From the ID, not the caller's instance, whose name may have unsaved changes.
        var membershipKey = MembershipKeyFor(roleId, role);

        using (var writeSession = OpenWriteSession())
        {
            var stored = await writeSession.LoadAsync<TRole>(roleId, cancellationToken);
            if (stored != null)
            {
                if (!string.Equals(stored.ConcurrencyStamp, role.ConcurrencyStamp, StringComparison.Ordinal))
                {
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }

                var changeVector = writeSession.Advanced.GetChangeVectorFor(stored);
                writeSession.Advanced.Evict(stored);
                writeSession.Delete(roleId, changeVector);

                try
                {
                    await writeSession.SaveChangesAsync(cancellationToken);
                }
                catch (ConcurrencyException e)
                {
                    _logger.LogInformation(e, "Concurrency conflict deleting role {RoleId}", roleId);
                    return IdentityResult.Failed(ErrorDescriber.ConcurrencyFailure());
                }
            }
            else
            {
                // Already deleted, for example by an earlier call whose cleanup below failed.
                _logger.LogInformation("Role {RoleId} is already deleted; removing it from users again", roleId);
            }
        }

        await EvictFromRequestSessionAsync(roleId, cancellationToken);
        await RemoveRoleFromUsersAsync(membershipKey, cancellationToken);
        return IdentityResult.Success;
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
    /// <remarks>A direct load by ID, so it never sees a stale index.</remarks>
    public virtual async Task<TRole?> FindByNameAsync(string normalizedRoleName, CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRoleName);
        return await _session.LoadIfExistsAsync<TRole>(Conventions.RoleIdFor<TRole>(normalizedRoleName, Store),
            cancellationToken);
    }

    private IDocumentStore Store => _session.Advanced.DocumentStore;

    /// <summary>The request session's database; all store operations target it.</summary>
    protected string DatabaseName =>
        (_session as InMemoryDocumentSessionOperations)?.DatabaseName ?? Store.Database;

    /// <summary>Opens a session for writes on the request session's database.</summary>
    protected virtual IAsyncDocumentSession OpenWriteSession() => Store.OpenAsyncSession(DatabaseName);

    /// <summary>The membership key for a role: the part of its ID after the collection prefix.</summary>
    private string MembershipKeyFor(string roleId, TRole role)
    {
        var prefix = Conventions.CollectionNameWithSeparator<TRole>(Store);
        return roleId.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && roleId.Length > prefix.Length
            ? Conventions.RoleMembershipKeyFor(roleId[prefix.Length..])
            : Conventions.RoleMembershipKeyFor(NormalizedNameOf(role));
    }

    private async Task RemoveRoleFromUsersAsync(string membershipKey, CancellationToken cancellationToken)
    {
        var collection = Store.Conventions.GetCollectionName(typeof(TUser)).Replace("'", "\\'");
        var query = new IndexQuery
        {
            Query = $$"""
                      from '{{collection}}' as u
                      where u.Roles = $role
                      update {
                          u.Roles = u.Roles.filter(r => r !== $role);
                      }
                      """,
            QueryParameters = new Parameters { ["role"] = membershipKey }
        };

        // Not allowing stale results, so users added to the role just before the delete are included.
        var operation = await Store.Operations.ForDatabase(DatabaseName).SendAsync(
            new PatchByQueryOperation(query, new QueryOperationOptions { StaleTimeout = MembershipCleanupStaleTimeout }),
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
