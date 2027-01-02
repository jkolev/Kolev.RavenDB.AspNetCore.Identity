using System.Runtime.Serialization;
using Microsoft.AspNetCore.Identity;
using Kolev.RavenDB.AspNetCore.Identity.ValueObjects;

namespace Kolev.RavenDB.AspNetCore.Identity.Models;

/// <summary>
/// Base user class for RavenDB Identity. Inherit from this class to add your own properties.
/// </summary>
public abstract class RavenIdentityUser
{
    private List<string> _roles = new();

    /// <summary>
    /// The ID of the user.
    /// </summary>
    public virtual string? Id { get; set; }

    /// <summary>
    /// The user name. Usually the same as the email.
    /// </summary>
    public virtual string? UserName { get; set; } = string.Empty;

    /// <summary>
    /// The password hash.
    /// </summary>
    public virtual string? PasswordHash { get; set; }

    /// <summary>
    /// The security stamp.
    /// </summary>
    public virtual string? SecurityStamp { get; set; }

    /// <summary>
    /// The concurrency stamp.
    /// </summary>
    public virtual string? ConcurrencyStamp { get; set; }

    private string _email = string.Empty;

    /// <summary>
    /// The email of the user. Automatically normalized to lowercase on set.
    /// </summary>
    public virtual string Email
    {
        get => _email;
        set => _email = string.IsNullOrWhiteSpace(value)
            ? string.Empty
            : new NormalizedEmail(value).Value;
    }

    /// <summary>
    /// The phone number.
    /// </summary>
    public virtual string? PhoneNumber { get; set; }

    /// <summary>
    /// Whether the user has confirmed their email address.
    /// </summary>
    public virtual bool EmailConfirmed { get; set; }

    /// <summary>
    /// Whether the user has confirmed their phone.
    /// </summary>
    public virtual bool PhoneNumberConfirmed { get; set; }

    /// <summary>
    /// Number of times sign in failed.
    /// </summary>
    public virtual int AccessFailedCount { get; set; }

    /// <summary>
    /// Whether the user is locked out.
    /// </summary>
    public virtual bool LockoutEnabled { get; set; }

    /// <summary>
    /// When the user lock out is over.
    /// </summary>
    public virtual DateTimeOffset? LockoutEnd { get; set; }

    /// <summary>
    /// Whether two-factor authentication is enabled. Change it with <see cref="UserManager{TUser}.SetTwoFactorEnabledAsync"/>.
    /// </summary>
    public virtual bool TwoFactorEnabled { get; set; }

    /// <summary>
    /// The authenticator app's shared key. Set it with <see cref="UserManager{TUser}.ResetAuthenticatorKeyAsync"/>.
    /// It's stored in plain text, because verifying a code needs it.
    /// </summary>
    public string? TwoFactorAuthenticatorKey { get; set; }

    /// <summary>
    /// The IDs of the user's roles. To modify them, use <see cref="UserManager{TUser}.AddToRoleAsync(TUser, string)"/> and <see cref="UserManager{TUser}.RemoveFromRolesAsync(TUser, IEnumerable{string})"/>.
    /// </summary>
    public virtual IReadOnlyList<string> Roles
    {
        get => _roles;
        // Null for a document saved with "Roles": null.
        private set => _roles = value?.ToList() ?? [];
    }

    /// <summary>The user's claims. Modify them through <see cref="UserManager{TUser}"/>.</summary>
    public virtual List<RavenIdentityUserClaim> Claims { get; private set => field = value ?? []; } = new();

    /// <summary>
    /// The logins of the user.
    /// </summary>
    public virtual List<UserLoginInfo> Logins { get; private set => field = value ?? []; } = new List<UserLoginInfo>();

    /// <summary>
    /// The user's passkeys. Change them with <see cref="UserManager{TUser}.AddOrUpdatePasskeyAsync"/> and
    /// <see cref="UserManager{TUser}.RemovePasskeyAsync"/>, or through <c>SignInManager</c>'s passkey methods.
    /// </summary>
    public virtual List<RavenIdentityUserPasskey> Passkeys { get; set; } = new();

    /// <summary>
    /// The unused two-factor recovery codes, in plain text as in EF Core Identity. Generate them with
    /// <see cref="UserManager{TUser}.GenerateNewTwoFactorRecoveryCodesAsync"/>; each is removed when redeemed.
    /// </summary>
    public virtual List<string> TwoFactorRecoveryCodes { get; set; } = new List<string>();

    /// <summary>
    /// Authentication tokens, such as the access and refresh tokens of an external login. Change them with
    /// <see cref="UserManager{TUser}.SetAuthenticationTokenAsync"/> and <see cref="UserManager{TUser}.RemoveAuthenticationTokenAsync"/>.
    /// </summary>
    public virtual List<IdentityUserAuthToken> Tokens { get; set; } = new List<IdentityUserAuthToken>();

    /// <summary>
    /// Gets the mutable roles list. This shouldn't be modified by user code; roles should be changed via UserManager instead.
    /// </summary>
    /// <returns>The internal mutable list of role names.</returns>
    internal List<string> GetRolesList() => _roles;

    /// <summary>
    /// Drops null entries from a document saved with them (outside the store, say), which would otherwise break
    /// sign-in and lookups.
    /// </summary>
    [OnDeserialized]
    private void RemoveNullEntries(StreamingContext context)
    {
        _roles.RemoveAll(r => r == null);
        Claims.RemoveAll(c => c == null);
        Logins.RemoveAll(l => l == null);
        Passkeys?.RemoveAll(p => p == null);
        Tokens?.RemoveAll(t => t == null);
        TwoFactorRecoveryCodes?.RemoveAll(c => c == null);
    }
}

/// <summary>
/// Entity that aids in loading users by a well-known name directly from the RavenDB ACID storage engine, bypassing the eventually consistent RavenDB indexes.
/// </summary>
[Obsolete("This has been replaced with RavenDB compare/exchange values which work cluster-wide.")]
public sealed class IdentityUserByUserName
{
    /// <summary>
    /// The ID of the user.
    /// </summary>
    public string UserId { get; set; }

    /// <summary>
    /// The user name.
    /// </summary>
    public string UserName { get; set; }

    /// <summary>
    /// Creates a new IdentityUserByUserName.
    /// </summary>
    /// <param name="userId">The user ID.</param>
    /// <param name="userName">The user name.</param>
    public IdentityUserByUserName(string userId, string userName)
    {
        UserId = userId;
        UserName = userName;
    }
}