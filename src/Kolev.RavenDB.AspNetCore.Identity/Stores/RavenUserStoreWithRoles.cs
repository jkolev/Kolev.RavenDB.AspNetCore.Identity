using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Raven.Client.Documents;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Models;

namespace Kolev.RavenDB.AspNetCore.Identity.Stores;

/// <summary><see cref="RavenUserStore{TUser}"/> plus role membership, for apps that use <typeparamref name="TRole"/>.</summary>
/// <remarks>
/// <see cref="RavenIdentityUser.Roles"/> holds each role's lowercased normalized name
/// (<see cref="Conventions.RoleMembershipKeyFor"/>). Changes are saved when <see cref="UserManager{TUser}"/> calls
/// <see cref="RavenUserStore{TUser}.UpdateAsync"/>.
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

        var role = await LoadRoleAsync(normalizedRoleName, cancellationToken);
        if (role == null)
        {
            throw new InvalidOperationException($"Role {normalizedRoleName} does not exist.");
        }

        var key = Conventions.RoleMembershipKeyFor(normalizedRoleName);
        var roles = user.GetRolesList();
        if (!roles.Contains(key, StringComparer.OrdinalIgnoreCase))
        {
            roles.Add(key);
        }
    }

    public virtual Task RemoveFromRoleAsync(TUser user, string normalizedRoleName,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRoleName);

        var key = Conventions.RoleMembershipKeyFor(normalizedRoleName);
        user.GetRolesList().RemoveAll(r => string.Equals(r, key, StringComparison.OrdinalIgnoreCase));
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Returns display names (<see cref="RavenIdentityRole.Name"/>), which role claims and
    /// <c>[Authorize(Roles = ...)]</c> compare exactly. Roles whose document no longer exists are skipped.
    /// </remarks>
    public virtual async Task<IList<string>> GetRolesAsync(TUser user, CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        if (user.Roles.Count == 0)
        {
            return new List<string>();
        }

        var store = Session.Advanced.DocumentStore;
        var ids = user.Roles.Select(r => Conventions.RoleIdFor<TRole>(r, store)).Distinct().ToArray();
        var roles = await Session.LoadAsync<TRole>(ids, cancellationToken);

        return ids
            .Select(id => roles.TryGetValue(id, out var role) ? role : null)
            .Where(role => role != null)
            .Select(role => role!.Name ?? role.NormalizedName!)
            .ToList();
    }

    /// <inheritdoc />
    /// <remarks>False for a role whose document no longer exists, matching <see cref="GetRolesAsync"/>.</remarks>
    public virtual async Task<bool> IsInRoleAsync(TUser user, string normalizedRoleName,
        CancellationToken cancellationToken)
    {
        ThrowIfNullDisposedCancelled(user, cancellationToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRoleName);

        var key = Conventions.RoleMembershipKeyFor(normalizedRoleName);
        return user.Roles.Contains(key, StringComparer.OrdinalIgnoreCase) &&
               await LoadRoleAsync(normalizedRoleName, cancellationToken) != null;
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

        var key = Conventions.RoleMembershipKeyFor(normalizedRoleName);
        var candidates = await Session.Query<TUser>()
            .Where(u => u.Roles.Any(r => r == key))
            .ToListAsync(cancellationToken);
        return candidates.Where(u => u.Roles.Contains(key, StringComparer.OrdinalIgnoreCase)).ToList();
    }

    private async Task<TRole?> LoadRoleAsync(string normalizedRoleName, CancellationToken cancellationToken) =>
        await Session.LoadIfExistsAsync<TRole>(
            Conventions.RoleIdFor<TRole>(normalizedRoleName, Session.Advanced.DocumentStore), cancellationToken);
}
