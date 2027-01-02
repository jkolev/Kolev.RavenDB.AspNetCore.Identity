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

    /// <summary>The longest compare/exchange key RavenDB accepts, in UTF-8 bytes.</summary>
    internal const int MaxKeyBytes = 512;

    /// <summary>True if RavenDB accepts <paramref name="key"/>: it ends well and is at most 512 UTF-8 bytes.</summary>
    internal static bool CanUseKey(string key) => CanReserve(key) && Encoding.UTF8.GetByteCount(key) <= MaxKeyBytes;

    /// <summary>True if an email can be reserved: its <c>emails/</c> key ends well and fits.</summary>
    internal static bool CanReserveEmail(string email) => CanReserve(email) && CanUseKey(CompareExchangeKeyFor(email));

    /// <summary>True if a user name can be reserved: its <c>usernames/</c> key ends well and fits.</summary>
    internal static bool CanReserveUserName(string userName) =>
        CanReserve(userName) && CanUseKey(UserNameCompareExchangeKeyFor(userName));

    /// <summary>True if a role name can be reserved: its <c>roles/</c> key ends well and fits.</summary>
    internal static bool CanReserveRoleName(string normalizedRoleName) =>
        CanReserve(normalizedRoleName) && CanUseKey(RoleNameCompareExchangeKeyFor(normalizedRoleName));

    /// <summary>True if a user ID can be used: it ends well and its <c>userstamps/</c> key fits.</summary>
    internal static bool CanUseUserId(string id) => CanReserve(id) && CanUseKey(ConcurrencyStampCompareExchangeKeyFor(id));

    /// <summary>True if a role ID can be used: it ends well and its <c>rolestamps/</c> key fits.</summary>
    internal static bool CanUseRoleId(string id) =>
        CanReserve(id) && CanUseKey(RoleConcurrencyStampCompareExchangeKeyFor(id));

    /// <summary>Why an ID failed <see cref="CanUseUserId"/> or <see cref="CanUseRoleId"/>.</summary>
    internal const string IdRequirement =
        "can't end in '/' or '|' (RavenDB doesn't accept such IDs in a cluster-wide transaction), and its stamp " +
        "key must fit RavenDB's 512-byte compare/exchange key limit";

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
