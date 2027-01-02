using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Raven.Client.Documents;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Models;

namespace Kolev.RavenDB.AspNetCore.Identity.Stores;

/// <summary><see cref="RavenUserStore{TUser}"/> plus role membership, for apps that use <typeparamref name="TRole"/>.</summary>
/// <remarks>
/// <see cref="RavenIdentityUser.Roles"/> holds role document IDs. Roles are found by name through their
/// <c>roles/</c> reservation, and an ID is only counted while its role document exists. Because a new role never
/// reuses a deleted role's ID, an ID left on a user after its role is deleted grants nothing. Changes are saved
/// when <see cref="UserManager{TUser}"/> calls <see cref="RavenUserStore{TUser}.UpdateAsync"/>.
/// </remarks>
public class RavenUserStore<TUser, TRole> : RavenUserStore<TUser>, IUserRoleStore<TUser>
    where TUser : RavenIdentityUser, new()
    where TRole : RavenIdentityRole, new()
{
    public RavenUserStore(IAsyncDocumentSession session, ILogger<RavenUserStore<TUser>> logger,
        IdentityErrorDescriber? describer = null)
        : base(session, logger, describer)
    {
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">The role doesn't exist.</exception>
    public virtual async Task AddToRoleAsync(TUser user, string normalizedRoleName,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRoleName);

        var role = await FindRoleAsync(normalizedRoleName, cancellationToken)
                   ?? throw new InvalidOperationException($"Role {normalizedRoleName} does not exist.");

        var roles = user.GetRolesList();
        if (!roles.Contains(role.Id!, StringComparer.OrdinalIgnoreCase))
        {
            roles.Add(role.Id!);
        }
    }

    /// <inheritdoc />
    /// <remarks>Does nothing if the role doesn't exist, like the EF Core store.</remarks>
    public virtual async Task RemoveFromRoleAsync(TUser user, string normalizedRoleName,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRoleName);

        var role = await FindRoleAsync(normalizedRoleName, cancellationToken);
        if (role != null)
        {
            user.GetRolesList().RemoveAll(r => string.Equals(r, role.Id, StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Returns display names (<see cref="RavenIdentityRole.Name"/>), which role claims and
    /// <c>[Authorize(Roles = ...)]</c> compare exactly. IDs whose role no longer exists are skipped, and so are
    /// retired IDs (a deleted role restored from a revision or a backup) and roles without a name. The roles are
    /// loaded in one request, and their stamp values in another, through a short-lived session, so a user in many
    /// roles doesn't use up the request session's request limit (30 by default).
    /// </remarks>
    public virtual async Task<IList<string>> GetRolesAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        if (user.Roles.Count == 0)
        {
            return new List<string>();
        }

        // A short-lived session also finds a role whose ID the request session recorded as missing.
        using var session = Session.Advanced.DocumentStore.OpenAsyncSession(DatabaseName);
        // A listed ID that names a document of another collection isn't a role.
        var roles = session.OnlyInCollectionOf(await session.LoadAsync<TRole>(
            user.Roles.Distinct(StringComparer.OrdinalIgnoreCase), cancellationToken));
        var found = user.Roles
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(id => roles.FirstOrDefault(r => Conventions.SameId(r.Key, id)))
            .Where(p => p.Value != null)
            .ToList();
        if (found.Count == 0)
        {
            return new List<string>();
        }

        var retired = await RoleLookup.RetiredIdsAsync(Session.Advanced.DocumentStore, DatabaseName,
            found.Select(p => p.Key), cancellationToken);
        return found
            .Where(p => !retired.Contains(p.Key))
            .Select(p => string.IsNullOrWhiteSpace(p.Value.Name) ? p.Value.NormalizedName : p.Value.Name)
            // A role without a name would make a role claim with a null value, which fails sign-in.
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Select(name => name!)
            .ToList();
    }

    /// <inheritdoc />
    /// <remarks>False if no role has that name.</remarks>
    public virtual async Task<bool> IsInRoleAsync(TUser user, string normalizedRoleName,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRoleName);

        var role = await FindRoleAsync(normalizedRoleName, cancellationToken);
        return role != null && user.Roles.Contains(role.Id!, StringComparer.OrdinalIgnoreCase);
    }

    /// <inheritdoc />
    /// <remarks>
    /// Uses an index, so very recent additions may be missing. Users the index still lists but who have since left
    /// the role are filtered out.
    /// </remarks>
    public virtual async Task<IList<TUser>> GetUsersInRoleAsync(string normalizedRoleName,
        CancellationToken cancellationToken)
    {
        ThrowIfDisposedOrCancelled(cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRoleName);

        var role = await FindRoleAsync(normalizedRoleName, cancellationToken);
        if (role == null)
        {
            return new List<TUser>();
        }

        var roleId = role.Id!;
        var candidates = await Session.Query<TUser>()
            .Where(u => u.Roles.Any(r => r == roleId))
            .ToListAsync(cancellationToken);
        return candidates.Where(u => u.Roles.Contains(roleId, StringComparer.OrdinalIgnoreCase)).ToList();
    }

    /// <summary>
    /// Finds a role by name as <see cref="RavenRoleStore{TRole,TUser}.FindByNameAsync"/> does, through a short-lived
    /// session so the request session's request count and record of missing IDs are untouched.
    /// </summary>
    private Task<TRole?> FindRoleAsync(string normalizedRoleName, CancellationToken cancellationToken) =>
        RoleLookup.FindRoleAsync<TRole>(Session.Advanced.DocumentStore, DatabaseName, normalizedRoleName,
            cancellationToken);
}
