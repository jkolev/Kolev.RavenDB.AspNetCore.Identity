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
    /// <c>[Authorize(Roles = ...)]</c> compare exactly. IDs whose role no longer exists are skipped.
    /// </remarks>
    public virtual async Task<IList<string>> GetRolesAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        if (user.Roles.Count == 0)
        {
            return new List<string>();
        }

        // One at a time, so a role whose ID the request session recorded as missing is still found.
        var names = new List<string>();
        foreach (var id in user.Roles.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var role = await Session.LoadIfExistsAsync<TRole>(id, cancellationToken);
            if (role != null)
            {
                names.Add(role.Name ?? role.NormalizedName!);
            }
        }

        return names;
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

    /// <summary>Finds a role by name through its reservation, without recording a missing ID in the session.</summary>
    private async Task<TRole?> FindRoleAsync(string normalizedRoleName, CancellationToken cancellationToken)
    {
        var roleId = await RoleLookup.FindRoleIdAsync(Session.Advanced.DocumentStore, DatabaseName,
            normalizedRoleName, cancellationToken);
        return roleId == null ? null : await Session.LoadIfExistsAsync<TRole>(roleId, cancellationToken);
    }
}
