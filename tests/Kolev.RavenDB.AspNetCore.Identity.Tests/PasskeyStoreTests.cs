using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Raven.Client.Documents.Operations.CompareExchange;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Models;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class PasskeyStoreTests : IdentityTestBase
{
    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static UserPasskeyInfo NewPasskey(byte[]? credentialId = null, uint signCount = 0, string? name = null) =>
        new(credentialId ?? RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(77),
            DateTimeOffset.UtcNow, signCount, ["internal", "hybrid"], isUserVerified: true, isBackupEligible: true,
            isBackedUp: false, attestationObject: [1, 2, 3], clientDataJson: [4, 5, 6])
        {
            Name = name
        };

    private async Task<IdentityResult> AddPasskeyAsync(string userId, UserPasskeyInfo passkey)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        return await users.AddOrUpdatePasskeyAsync((await users.FindByIdAsync(userId))!, passkey);
    }

    private async Task<TestUser?> FindByPasskeyAsync(byte[] credentialId)
    {
        await using var scope = NewScope();
        return await Users(scope).FindByPasskeyIdAsync(credentialId);
    }

    private async Task<string?> PasskeyReservationFor(byte[] credentialId)
    {
        var result = await Store.Operations.SendAsync(
            new GetCompareExchangeValueOperation<string>(Conventions.PasskeyCompareExchangeKeyFor(credentialId)));
        return result?.Value;
    }

    [Fact]
    public async Task UserManager_ReportsPasskeySupport()
    {
        await using var scope = NewScope();
        Assert.True(Users(scope).SupportsUserPasskey);
    }

    [Fact]
    public async Task AddPasskey_IsSavedWithEveryField_AndReservesTheCredentialId()
    {
        var id = await CreateUserAsync("alice@example.com");
        var passkey = NewPasskey(signCount: 7, name: "Laptop");

        AssertSucceeded(await AddPasskeyAsync(id, passkey));

        Assert.Equal(id, await PasskeyReservationFor(passkey.CredentialId));

        await using var scope = NewScope();
        var users = Users(scope);
        var user = (await users.FindByIdAsync(id))!;
        var stored = Assert.Single(await users.GetPasskeysAsync(user));
        Assert.Equal(passkey.CredentialId, stored.CredentialId);
        Assert.Equal(passkey.PublicKey, stored.PublicKey);
        Assert.Equal("Laptop", stored.Name);
        Assert.Equal(passkey.CreatedAt, stored.CreatedAt);
        Assert.Equal(7u, stored.SignCount);
        Assert.Equal(["internal", "hybrid"], stored.Transports!);
        Assert.True(stored.IsUserVerified);
        Assert.True(stored.IsBackupEligible);
        Assert.False(stored.IsBackedUp);
        Assert.Equal([1, 2, 3], stored.AttestationObject);
        Assert.Equal([4, 5, 6], stored.ClientDataJson);

        Assert.Equal(passkey.PublicKey, (await users.GetPasskeyAsync(user, passkey.CredentialId))?.PublicKey);
        Assert.Null(await users.GetPasskeyAsync(user, RandomNumberGenerator.GetBytes(32)));
    }

    [Fact]
    public async Task FindByPasskeyId_FindsTheOwner_AndNothingForAnUnknownCredential()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        var bobId = await CreateUserAsync("bob@example.com");
        var alicePasskey = NewPasskey();
        var bobPasskey = NewPasskey();
        AssertSucceeded(await AddPasskeyAsync(aliceId, alicePasskey));
        AssertSucceeded(await AddPasskeyAsync(bobId, bobPasskey));

        Assert.Equal(aliceId, (await FindByPasskeyAsync(alicePasskey.CredentialId))?.Id);
        Assert.Equal(bobId, (await FindByPasskeyAsync(bobPasskey.CredentialId))?.Id);
        Assert.Null(await FindByPasskeyAsync(RandomNumberGenerator.GetBytes(32)));
    }

    [Fact]
    public async Task AddOrUpdate_WithTheSameCredentialId_ReplacesThePasskey()
    {
        var id = await CreateUserAsync("alice@example.com");
        var credentialId = RandomNumberGenerator.GetBytes(32);
        AssertSucceeded(await AddPasskeyAsync(id, NewPasskey(credentialId, signCount: 1, name: "Old name")));

        AssertSucceeded(await AddPasskeyAsync(id, NewPasskey(credentialId, signCount: 2, name: "New name")));

        var stored = Assert.Single((await LoadFresh(id))!.Passkeys);
        Assert.Equal(2u, stored.SignCount);
        Assert.Equal("New name", stored.Name);
        Assert.Equal(id, await PasskeyReservationFor(credentialId));
    }

    [Fact]
    public async Task RemovePasskey_ReleasesTheCredentialId()
    {
        var id = await CreateUserAsync("alice@example.com");
        var removed = NewPasskey();
        var kept = NewPasskey();
        AssertSucceeded(await AddPasskeyAsync(id, removed));
        AssertSucceeded(await AddPasskeyAsync(id, kept));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.RemovePasskeyAsync((await users.FindByIdAsync(id))!, removed.CredentialId));
        }

        Assert.Null(await PasskeyReservationFor(removed.CredentialId));
        Assert.Null(await FindByPasskeyAsync(removed.CredentialId));
        Assert.Equal(id, (await FindByPasskeyAsync(kept.CredentialId))?.Id);
        Assert.Equal(kept.CredentialId, Assert.Single((await LoadFresh(id))!.Passkeys).CredentialId);
    }

    [Fact]
    public async Task AddPasskey_RegisteredToAnotherUser_ReturnsDuplicatePasskey()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        var bobId = await CreateUserAsync("bob@example.com");
        var passkey = NewPasskey();
        AssertSucceeded(await AddPasskeyAsync(aliceId, passkey));

        var result = await AddPasskeyAsync(bobId, NewPasskey(passkey.CredentialId));

        Assert.Contains(result.Errors, e => e.Code == RavenUserStore<TestUser>.DuplicatePasskeyCode);
        Assert.Empty((await LoadFresh(bobId))!.Passkeys);
        Assert.Equal(aliceId, (await FindByPasskeyAsync(passkey.CredentialId))?.Id);
    }

    [Fact]
    public async Task Create_WithAPasskeyRegisteredToAnotherUser_ReturnsDuplicatePasskey()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        var passkey = NewPasskey();
        AssertSucceeded(await AddPasskeyAsync(aliceId, passkey));

        await using var scope = NewScope();
        var users = Users(scope);
        var bob = new TestUser { Email = "bob@example.com", UserName = "bob@example.com" };
        bob.Passkeys.Add(RavenIdentityUserPasskey.FromInfo(NewPasskey(passkey.CredentialId)));
        var result = await users.CreateAsync(bob);

        Assert.Contains(result.Errors, e => e.Code == RavenUserStore<TestUser>.DuplicatePasskeyCode);
        Assert.Equal(1, await UserDocumentCount());
    }

    [Fact]
    public async Task Create_WithAPasskey_ReservesIt()
    {
        await using var scope = NewScope();
        var users = Users(scope);
        var passkey = NewPasskey();
        var alice = new TestUser { Email = "alice@example.com", UserName = "alice@example.com" };
        alice.Passkeys.Add(RavenIdentityUserPasskey.FromInfo(passkey));

        AssertSucceeded(await users.CreateAsync(alice));

        Assert.Equal(alice.Id, await PasskeyReservationFor(passkey.CredentialId));
    }

    [Fact]
    public async Task DeleteUser_ReleasesItsPasskeys()
    {
        var id = await CreateUserAsync("alice@example.com");
        var passkey = NewPasskey();
        AssertSucceeded(await AddPasskeyAsync(id, passkey));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.DeleteAsync((await users.FindByIdAsync(id))!));
        }

        Assert.Null(await PasskeyReservationFor(passkey.CredentialId));

        // The credential can now be registered to someone else.
        var bobId = await CreateUserAsync("bob@example.com");
        AssertSucceeded(await AddPasskeyAsync(bobId, NewPasskey(passkey.CredentialId)));
    }

    [Fact]
    public async Task FindByPasskeyId_WithAReservationForAUserWithoutThatPasskey_ReturnsNull()
    {
        var id = await CreateUserAsync("alice@example.com");
        var credentialId = RandomNumberGenerator.GetBytes(32);
        // A reservation that doesn't match the user document, for example one written by hand.
        await Store.Operations.SendAsync(new PutCompareExchangeValueOperation<string>(
            Conventions.PasskeyCompareExchangeKeyFor(credentialId), id, 0));

        Assert.Null(await FindByPasskeyAsync(credentialId));
    }

    [Fact]
    public async Task AddPasskey_OnAStaleCopy_ReturnsConcurrencyFailure()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using var staleScope = NewScope();
        var staleUsers = Users(staleScope);
        var stale = (await staleUsers.FindByIdAsync(id))!;

        AssertSucceeded(await AddPasskeyAsync(id, NewPasskey()));
        var late = NewPasskey();
        var result = await staleUsers.AddOrUpdatePasskeyAsync(stale, late);

        Assert.Contains(result.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Single((await LoadFresh(id))!.Passkeys);
        Assert.Null(await PasskeyReservationFor(late.CredentialId));
    }
}
