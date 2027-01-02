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

    /// <summary>
    /// False for values whose reservation key RavenDB rejects in a cluster-wide transaction: keys (like document IDs)
    /// there can't end in <c>/</c> or <c>|</c>.
    /// </summary>
    internal static bool CanReserve(string value) => !value.EndsWith('/') && !value.EndsWith('|');

    /// <summary>
    /// The stamp value of a deleted role, and of a deleted user that had none. An update that found no stamp value
    /// then fails instead of creating one and writing the document back. A new user with the ID takes it over; a role
    /// ID that has it is retired for good, so users still listing it never get another role.
    /// </summary>
    internal const string DeletedStampValue = "deleted";

    /// <summary>True if two document IDs name the same document: RavenDB IDs ignore case.</summary>
    internal static bool SameId(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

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

    /// <summary>Prefix of the compare/exchange keys that tie a passkey's credential ID to one user.</summary>
    public const string PasskeyReservationKeyPrefix = "passkeys/";

    /// <summary>Gets the reservation key for a passkey: <c>passkeys/{sha256-hex of the credential ID}</c>.</summary>
    /// <remarks>Hashed because credential IDs are binary, up to 1023 bytes, and compare/exchange keys ignore case.</remarks>
    public static string PasskeyCompareExchangeKeyFor(byte[] credentialId) =>
        PasskeyReservationKeyPrefix + Convert.ToHexStringLower(SHA256.HashData(credentialId));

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

    /// <summary>Prefix of the compare/exchange keys that keep role names unique.</summary>
    public const string RoleNameReservationKeyPrefix = "roles/";

    /// <summary>Gets the reservation key for a role name: <c>roles/{normalized-name-lowercase}</c>.</summary>
    /// <remarks>Its value is the role's document ID.</remarks>
    public static string RoleNameCompareExchangeKeyFor(string normalizedRoleName)
    {
        return RoleNameReservationKeyPrefix + normalizedRoleName.ToLowerInvariant();
    }

    /// <summary>Prefix of the compare/exchange keys that hold each role's current concurrency stamp.</summary>
    public const string RoleConcurrencyStampKeyPrefix = "rolestamps/";

    /// <summary>Gets the concurrency stamp key for a role: <c>rolestamps/{roleId}</c>.</summary>
    /// <remarks>Updated in the same cluster-wide transaction as the role document, like the user stamp key.</remarks>
    public static string RoleConcurrencyStampCompareExchangeKeyFor(string roleId)
    {
        return RoleConcurrencyStampKeyPrefix + roleId.ToLowerInvariant();
    }
}
