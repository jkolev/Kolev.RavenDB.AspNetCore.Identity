using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>Registers a passkey and signs in with it through SignInManager, with a software authenticator.</summary>
public class PasskeySignInTests : IdentityTestBase
{
    private const string Origin = "https://localhost";

    private static SignInManager<TestUser> SignIn(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<SignInManager<TestUser>>();

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    /// <summary>Runs registration as a browser would, and saves the passkey the way an app does.</summary>
    private async Task RegisterAsync(string userId, SoftwareAuthenticator authenticator)
    {
        string optionsJson, cookie;
        await using (var scope = NewScope())
        {
            var context = HttpContextFor(scope);
            var user = (await Users(scope).FindByIdAsync(userId))!;
            optionsJson = await SignIn(scope).MakePasskeyCreationOptionsAsync(new PasskeyUserEntity
            {
                Id = user.Id!,
                Name = user.UserName!,
                DisplayName = user.UserName!
            });
            cookie = CookiesSetBy(context);
        }

        var credentialJson = authenticator.Create(optionsJson);

        await using (var scope = NewScope())
        {
            HttpContextFor(scope, cookie);
            var attestation = await SignIn(scope).PerformPasskeyAttestationAsync(credentialJson);
            Assert.True(attestation.Succeeded, attestation.Failure?.Message);

            var users = Users(scope);
            AssertSucceeded(await users.AddOrUpdatePasskeyAsync((await users.FindByIdAsync(userId))!,
                attestation.Passkey));
        }
    }

    /// <summary>Signs in with the passkey as a browser would.</summary>
    private async Task<Microsoft.AspNetCore.Identity.SignInResult> PasskeySignInAsync(
        SoftwareAuthenticator authenticator)
    {
        string optionsJson, cookie;
        await using (var scope = NewScope())
        {
            var context = HttpContextFor(scope);
            optionsJson = await SignIn(scope).MakePasskeyRequestOptionsAsync(null);
            cookie = CookiesSetBy(context);
        }

        var credentialJson = authenticator.Get(optionsJson);

        await using (var scope = NewScope())
        {
            HttpContextFor(scope, cookie);
            return await SignIn(scope).PasskeySignInAsync(credentialJson);
        }
    }

    [Fact]
    public async Task RegisteredPasskey_SignsTheUserIn_AndSavesTheNewSignCount()
    {
        var id = await CreateUserAsync("alice@example.com");
        var authenticator = new SoftwareAuthenticator(Origin);

        await RegisterAsync(id, authenticator);

        var stored = Assert.Single((await LoadFresh(id))!.Passkeys);
        Assert.Equal(authenticator.CredentialId, stored.CredentialId);

        Assert.True((await PasskeySignInAsync(authenticator)).Succeeded);
        Assert.Equal(authenticator.SignCount, Assert.Single((await LoadFresh(id))!.Passkeys).SignCount);

        Assert.True((await PasskeySignInAsync(authenticator)).Succeeded);
        Assert.Equal(authenticator.SignCount, Assert.Single((await LoadFresh(id))!.Passkeys).SignCount);
    }

    [Fact]
    public async Task RemovedPasskey_NoLongerSignsIn()
    {
        var id = await CreateUserAsync("alice@example.com");
        var authenticator = new SoftwareAuthenticator(Origin);
        await RegisterAsync(id, authenticator);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.RemovePasskeyAsync((await users.FindByIdAsync(id))!,
                authenticator.CredentialId));
        }

        Assert.False((await PasskeySignInAsync(authenticator)).Succeeded);
    }

    [Fact]
    public async Task UnregisteredPasskey_DoesNotSignIn()
    {
        await CreateUserAsync("alice@example.com");

        Assert.False((await PasskeySignInAsync(new SoftwareAuthenticator(Origin))).Succeeded);
    }

    /// <summary>
    /// A minimal WebAuthn authenticator: one ES256 credential, "none" attestation, user present and verified.
    /// </summary>
    private sealed class SoftwareAuthenticator(string origin)
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private byte[]? _userHandle;

        public byte[] CredentialId { get; } = RandomNumberGenerator.GetBytes(16);

        public uint SignCount { get; private set; }

        public string Create(string creationOptionsJson)
        {
            var options = JsonNode.Parse(creationOptionsJson)!;
            var rpId = (string?)options["rp"]?["id"] ?? new Uri(origin).Host;
            _userHandle = WebEncoders.Base64UrlDecode((string)options["user"]!["id"]!);

            var clientData = ClientData("webauthn.create", (string)options["challenge"]!);
            var authenticatorData = AuthenticatorData(rpId, attestedCredential: true);
            var attestationObject = Cbor.Map(
                (Cbor.Text("fmt"), Cbor.Text("none")),
                (Cbor.Text("attStmt"), Cbor.Map()),
                (Cbor.Text("authData"), Cbor.Bytes(authenticatorData)));

            return Credential(new JsonObject
            {
                ["clientDataJSON"] = B64(clientData),
                ["attestationObject"] = B64(attestationObject),
                ["transports"] = new JsonArray("internal")
            });
        }

        public string Get(string requestOptionsJson)
        {
            var options = JsonNode.Parse(requestOptionsJson)!;
            var rpId = (string?)options["rpId"] ?? new Uri(origin).Host;

            SignCount++;
            var clientData = ClientData("webauthn.get", (string)options["challenge"]!);
            var authenticatorData = AuthenticatorData(rpId, attestedCredential: false);
            var signature = _key.SignData([.. authenticatorData, .. SHA256.HashData(clientData)],
                HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

            return Credential(new JsonObject
            {
                ["clientDataJSON"] = B64(clientData),
                ["authenticatorData"] = B64(authenticatorData),
                ["signature"] = B64(signature),
                ["userHandle"] = _userHandle == null ? null : B64(_userHandle)
            });
        }

        private string Credential(JsonObject response) => new JsonObject
        {
            ["id"] = B64(CredentialId),
            ["rawId"] = B64(CredentialId),
            ["type"] = "public-key",
            ["authenticatorAttachment"] = "platform",
            ["response"] = response,
            ["clientExtensionResults"] = new JsonObject()
        }.ToJsonString();

        private byte[] ClientData(string type, string challenge) =>
            JsonSerializer.SerializeToUtf8Bytes(new JsonObject
            {
                ["type"] = type,
                ["challenge"] = challenge,
                ["origin"] = origin,
                ["crossOrigin"] = false
            });

        private byte[] AuthenticatorData(string rpId, bool attestedCredential)
        {
            // User present, user verified, and attested credential data on registration.
            var flags = (byte)(0x01 | 0x04 | (attestedCredential ? 0x40 : 0));
            var data = new List<byte>(SHA256.HashData(Encoding.UTF8.GetBytes(rpId))) { flags };
            var counter = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(counter, SignCount);
            data.AddRange(counter);

            if (attestedCredential)
            {
                data.AddRange(new byte[16]); // AAGUID
                var length = new byte[2];
                BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)CredentialId.Length);
                data.AddRange(length);
                data.AddRange(CredentialId);

                var point = _key.ExportParameters(false).Q;
                data.AddRange(Cbor.Map(
                    (Cbor.Int(1), Cbor.Int(2)), // kty: EC2
                    (Cbor.Int(3), Cbor.Int(-7)), // alg: ES256
                    (Cbor.Int(-1), Cbor.Int(1)), // crv: P-256
                    (Cbor.Int(-2), Cbor.Bytes(point.X!)),
                    (Cbor.Int(-3), Cbor.Bytes(point.Y!))));
            }

            return data.ToArray();
        }

        private static string B64(byte[] bytes) => WebEncoders.Base64UrlEncode(bytes);
    }

    /// <summary>Just enough CBOR (RFC 8949) for an attestation object and a COSE key.</summary>
    private static class Cbor
    {
        public static byte[] Int(long value) =>
            value >= 0 ? Head(0, (ulong)value) : Head(1, (ulong)(-1 - value));

        public static byte[] Bytes(byte[] value) => [.. Head(2, (ulong)value.Length), .. value];

        public static byte[] Text(string value)
        {
            var utf8 = Encoding.UTF8.GetBytes(value);
            return [.. Head(3, (ulong)utf8.Length), .. utf8];
        }

        public static byte[] Map(params (byte[] Key, byte[] Value)[] entries) =>
            [.. Head(5, (ulong)entries.Length), .. entries.SelectMany(e => e.Key.Concat(e.Value))];

        private static byte[] Head(int major, ulong value)
        {
            var type = (byte)(major << 5);
            return value switch
            {
                < 24 => [(byte)(type | (byte)value)],
                <= byte.MaxValue => [(byte)(type | 24), (byte)value],
                <= ushort.MaxValue => [(byte)(type | 25), (byte)(value >> 8), (byte)value],
                _ => [(byte)(type | 26), (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]
            };
        }
    }
}
