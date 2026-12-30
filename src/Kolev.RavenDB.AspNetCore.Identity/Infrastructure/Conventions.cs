using System.Security.Cryptography;
using System.Text;
using Raven.Client.Documents;
using Kolev.RavenDB.AspNetCore.Identity.Models;

namespace Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

public static class Conventions
{
    /// <summary>
    /// The prefix used for compare/exchange values used by RavenDB.Identity to ensure user uniqueness based on email address.
    /// </summary>
    public const string EmailReservationKeyPrefix = "emails/";

    /// <summary>
    /// Gets the compare/exchange key used to store the specified email address.
    /// </summary>
    /// <param name="email">The email address to generate a key for.</param>
    /// <returns>The compare/exchange key in the format "emails/{email}".</returns>
    public static string CompareExchangeKeyFor(string email)
    {
        return EmailReservationKeyPrefix + email.ToLowerInvariant();
    }

    /// <summary>Prefix of the compare/exchange keys that keep user names unique.</summary>
    public const string UserNameReservationKeyPrefix = "usernames/";

    /// <summary>Gets the reservation key for a user name: <c>usernames/{username}</c>.</summary>
    public static string UserNameCompareExchangeKeyFor(string userName)
    {
        return UserNameReservationKeyPrefix + userName.ToLowerInvariant();
    }

    /// <summary>Prefix of the compare/exchange keys that tie an external login to one user.</summary>
    public const string LoginReservationKeyPrefix = "logins/";

    /// <summary>Gets the reservation key for an external login: <c>logins/{sha256-hex}</c>.</summary>
    /// <remarks>
    /// Hashed because provider keys are case-sensitive and compare/exchange keys aren't. The length prefix keeps
    /// ("ab", "c") and ("a", "bc") apart.
    /// </remarks>
    public static string LoginCompareExchangeKeyFor(string loginProvider, string providerKey)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes($"{loginProvider.Length}:{loginProvider}{providerKey}"));
        return LoginReservationKeyPrefix + Convert.ToHexStringLower(bytes);
    }

    /// <summary>Prefix of the compare/exchange keys that hold each user's current concurrency stamp.</summary>
    public const string ConcurrencyStampKeyPrefix = "userstamps/";

    /// <summary>Gets the concurrency stamp key for a user: <c>userstamps/{userId}</c>.</summary>
    /// <remarks>
    /// Updated in the same cluster-wide transaction as the user document, so two writers that loaded the same
    /// stamp can't both commit.
    /// </remarks>
    public static string ConcurrencyStampCompareExchangeKeyFor(string userId)
    {
        return ConcurrencyStampKeyPrefix + userId.ToLowerInvariant();
    }

    /// <summary>
    /// Gets the collection name of the specified type.
    /// </summary>
    /// <typeparam name="T">The entity type.</typeparam>
    /// <param name="db">The RavenDB document store.</param>
    /// <returns>The collection name, e.g. "AppUsers".</returns>
    public static string CollectionNameFor<T>(IDocumentStore db)
    {
        var entityName = db.Conventions.GetCollectionName(typeof(T));
        return db.Conventions.TransformTypeCollectionNameToDocumentIdPrefix(entityName);
    }

    /// <summary>
    /// Gets the collection name with separator for the specified type.
    /// </summary>
    /// <typeparam name="T">The entity type.</typeparam>
    /// <param name="db">The RavenDB document store.</param>
    /// <returns>The collection name with separator, e.g. "AppUsers/".</returns>
    public static string CollectionNameWithSeparator<T>(IDocumentStore db)
    {
        return CollectionNameFor<T>(db) + db.Conventions.IdentityPartsSeparator;
    }

    /// <summary>
    /// Creates the ID for the role with the specified name.
    /// </summary>
    /// <typeparam name="TRole">The type of role.</typeparam>
    /// <param name="roleName">The name of the role.</param>
    /// <param name="db">The Raven database. Used for finding the collection name for <typeparamref name="TRole"/>s and the identity parts separator.</param>
    /// <returns>An ID for the role with the specified name.</returns>
    public static string RoleIdFor<TRole>(string roleName, IDocumentStore db)
        where TRole : RavenIdentityRole
    {
        return CollectionNameWithSeparator<TRole>(db) + RoleMembershipKeyFor(roleName);
    }

    /// <summary>
    /// Gets the value stored in <see cref="RavenIdentityUser.Roles"/> for a role: its normalized name, lowercased.
    /// </summary>
    public static string RoleMembershipKeyFor(string normalizedRoleName)
    {
        return normalizedRoleName.ToLowerInvariant();
    }
}