using Microsoft.AspNetCore.Identity;

namespace Kolev.RavenDB.AspNetCore.Identity.Models;

/// <summary>A passkey (WebAuthn credential) stored on a <see cref="RavenIdentityUser"/>.</summary>
/// <remarks>
/// Mirrors <see cref="UserPasskeyInfo"/>, whose properties are mostly read-only and so can't be deserialized
/// directly. Byte arrays are stored as Base64. The credential ID is unique across users through a
/// <c>passkeys/{sha256}</c> compare/exchange reservation.
/// </remarks>
public class RavenIdentityUserPasskey
{
    /// <summary>The credential ID the authenticator assigned.</summary>
    public byte[] CredentialId { get; set; } = [];

    /// <summary>The credential's public key, COSE-encoded.</summary>
    public byte[] PublicKey { get; set; } = [];

    /// <summary>A name the user gave the passkey, such as the device it's on.</summary>
    public string? Name { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>The signature counter from the last sign-in, used to detect cloned authenticators.</summary>
    public uint SignCount { get; set; }

    /// <summary>How the browser can reach the authenticator, such as <c>usb</c> or <c>internal</c>.</summary>
    public string[]? Transports { get; set; }

    public bool IsUserVerified { get; set; }

    public bool IsBackupEligible { get; set; }

    public bool IsBackedUp { get; set; }

    public byte[] AttestationObject { get; set; } = [];

    public byte[] ClientDataJson { get; set; } = [];

    public static RavenIdentityUserPasskey FromInfo(UserPasskeyInfo info) => new()
    {
        CredentialId = info.CredentialId,
        PublicKey = info.PublicKey,
        Name = info.Name,
        CreatedAt = info.CreatedAt,
        SignCount = info.SignCount,
        Transports = info.Transports,
        IsUserVerified = info.IsUserVerified,
        IsBackupEligible = info.IsBackupEligible,
        IsBackedUp = info.IsBackedUp,
        AttestationObject = info.AttestationObject,
        ClientDataJson = info.ClientDataJson
    };

    public UserPasskeyInfo ToInfo() =>
        new(CredentialId, PublicKey, CreatedAt, SignCount, Transports, IsUserVerified, IsBackupEligible, IsBackedUp,
            AttestationObject, ClientDataJson)
        {
            Name = Name
        };

    /// <summary>Whether this passkey has <paramref name="credentialId"/> (byte for byte).</summary>
    public bool Matches(byte[] credentialId) => CredentialId.AsSpan().SequenceEqual(credentialId);
}
