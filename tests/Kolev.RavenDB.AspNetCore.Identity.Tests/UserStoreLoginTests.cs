using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Raven.Client.Documents.Operations.CompareExchange;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class UserStoreLoginTests : IdentityTestBase
{
    private async Task AddLoginsAsync(string userId, params (string Provider, string Key)[] logins)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        var user = await users.FindByIdAsync(userId);
        foreach (var (provider, key) in logins)
        {
            var result = await users.AddLoginAsync(user!, new UserLoginInfo(provider, key, provider));
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }
    }

    /// <summary>Looks up twice, waiting for indexing in between, so staleness can't explain the result.</summary>
    private async Task<TestUser?> FindByLoginAfterIndexingAsync(string provider, string key)
    {
        await using (var warmup = NewScope())
        {
            await Users(warmup).FindByLoginAsync(provider, key);
        }

        WaitForIndexing(Store);

        await using var scope = NewScope();
        return await Users(scope).FindByLoginAsync(provider, key);
    }

    private async Task<string?> LoginReservationFor(string provider, string key)
    {
        var result = await Store.Operations.SendAsync(
            new GetCompareExchangeValueOperation<string>(Conventions.LoginCompareExchangeKeyFor(provider, key)));
        return result?.Value;
    }

    [Fact]
    public async Task AddLogin_ReservesLogin_AndIsFoundImmediately()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        await AddLoginsAsync(aliceId, ("Google", "111"));

        Assert.Equal(aliceId, await LoginReservationFor("Google", "111"));

        await using var scope = NewScope();
        Assert.Equal(aliceId, (await Users(scope).FindByLoginAsync("Google", "111"))?.Id);
    }

    [Fact]
    public async Task AddLogin_AlreadyAssociatedWithAnotherUser_AtStoreLevel_ReturnsLoginAlreadyAssociated()
    {
        // Bypasses UserManager's FindByLoginAsync check, like a race between two requests.
        var aliceId = await CreateUserAsync("alice@example.com");
        var bobId = await CreateUserAsync("bob@example.com");
        await AddLoginsAsync(aliceId, ("Google", "111"));

        await using (var scope = NewScope())
        {
            var store = (IUserLoginStore<TestUser>)UserStore(scope);
            var bob = await store.FindByIdAsync(bobId, CancellationToken.None);
            await store.AddLoginAsync(bob!, new UserLoginInfo("Google", "111", "Google"), CancellationToken.None);

            var result = await store.UpdateAsync(bob!, CancellationToken.None);

            Assert.False(result.Succeeded);
            Assert.Contains(result.Errors, e => e.Code == "LoginAlreadyAssociated");
        }

        Assert.Empty((await LoadFresh(bobId))!.Logins);
        Assert.Equal(aliceId, await LoginReservationFor("Google", "111"));
    }

    [Fact]
    public async Task AddLogin_ConcurrentSameLoginForDifferentUsers_ExactlyOneSucceeds()
    {
        const int users = 5;
        var ids = new List<string>();
        for (var i = 0; i < users; i++)
        {
            ids.Add(await CreateUserAsync($"user{i}@example.com"));
        }

        var results = await Task.WhenAll(ids.Select(async id =>
        {
            await using var scope = NewScope();
            var store = (IUserLoginStore<TestUser>)UserStore(scope);
            var user = await store.FindByIdAsync(id, CancellationToken.None);
            await store.AddLoginAsync(user!, new UserLoginInfo("Google", "shared", "Google"), CancellationToken.None);
            return (result: await store.UpdateAsync(user!, CancellationToken.None), id);
        }));

        var winners = results.Where(r => r.result.Succeeded).ToList();
        Assert.Single(winners);
        Assert.All(results.Where(r => !r.result.Succeeded),
            r => Assert.Contains(r.result.Errors, e => e.Code == "LoginAlreadyAssociated"));
        Assert.Equal(winners[0].id, await LoginReservationFor("Google", "shared"));
    }

    [Fact]
    public async Task RemoveLogin_ReleasesReservation()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        await AddLoginsAsync(aliceId, ("Google", "111"), ("Facebook", "222"));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var alice = await users.FindByIdAsync(aliceId);
            var result = await users.RemoveLoginAsync(alice!, "Google", "111");
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Null(await LoginReservationFor("Google", "111"));
        Assert.Equal(aliceId, await LoginReservationFor("Facebook", "222"));

        // The released login can now be linked to someone else.
        var bobId = await CreateUserAsync("bob@example.com");
        await AddLoginsAsync(bobId, ("Google", "111"));
        Assert.Equal(bobId, await LoginReservationFor("Google", "111"));
    }

    [Fact]
    public async Task Delete_ReleasesLoginReservations()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        await AddLoginsAsync(aliceId, ("Google", "111"));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var result = await users.DeleteAsync((await users.FindByIdAsync(aliceId))!);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Null(await LoginReservationFor("Google", "111"));
    }

    [Fact]
    public async Task LegacyLoginWithoutReservation_IsFoundExactly_AndBackfilledOnUpdate()
    {
        // Saved by an earlier version: logins on the document, no reservations.
        string id;
        using (var session = Store.OpenAsyncSession())
        {
            var legacy = new TestUser { Email = "legacy@example.com", UserName = "legacy" };
            legacy.Logins.Add(new UserLoginInfo("Google", "111", "Google"));
            legacy.Logins.Add(new UserLoginInfo("Facebook", "222", "Facebook"));
            await session.StoreAsync(legacy);
            await session.SaveChangesAsync();
            id = legacy.Id!;
        }

        Assert.Equal(id, (await FindByLoginAfterIndexingAsync("Google", "111"))?.Id);
        Assert.Null(await FindByLoginAfterIndexingAsync("Google", "222"));
        Assert.Null(await LoginReservationFor("Google", "111"));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(id);
            var result = await users.SetPhoneNumberAsync(user!, "123");
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal(id, await LoginReservationFor("Google", "111"));
        Assert.Equal(id, await LoginReservationFor("Facebook", "222"));
    }

    [Fact]
    public async Task FindByLogin_DoesNotMatchProviderAndKeyFromDifferentLogins()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        await AddLoginsAsync(aliceId, ("Google", "111"), ("Facebook", "222"));

        // Alice has a Google login and a login with key 222, but no Google login with key 222.
        Assert.Null(await FindByLoginAfterIndexingAsync("Google", "222"));
        Assert.Equal(aliceId, (await FindByLoginAfterIndexingAsync("Google", "111"))?.Id);
        Assert.Equal(aliceId, (await FindByLoginAfterIndexingAsync("Facebook", "222"))?.Id);
    }

    [Fact]
    public async Task FindByLogin_ProviderKeyIsCaseSensitive()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        await AddLoginsAsync(aliceId, ("Oidc", "AbC"));

        Assert.Equal(aliceId, (await FindByLoginAfterIndexingAsync("Oidc", "AbC"))?.Id);
        Assert.Null(await FindByLoginAfterIndexingAsync("Oidc", "abc"));
    }

    [Fact]
    public async Task CreateThenAddLoginAndClaim_InTheSameRequest()
    {
        // The external sign-up flow: CreateAsync, then AddLoginAsync on the same instance.
        string id;
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = new TestUser { Email = "alice@example.com", UserName = "alice@example.com" };
            Assert.True((await users.CreateAsync(user)).Succeeded);
            Assert.True((await users.AddLoginAsync(user, new UserLoginInfo("Google", "111", "Google"))).Succeeded);
            Assert.True((await users.AddClaimAsync(user, new Claim("department", "sales"))).Succeeded);
            id = user.Id!;

            // The app's save-changes middleware.
            await RequestSession(scope).SaveChangesAsync();
        }

        Assert.Equal(id, await LoginReservationFor("Google", "111"));
        var stored = await LoadFresh(id);
        Assert.Single(stored!.Logins);
        Assert.Single(stored.Claims);
    }

    [Fact]
    public async Task Create_WithLogins_ReservesThem_AndRejectsTakenOnes()
    {
        await using var scope = NewScope();
        var store = UserStore(scope);

        var alice = new TestUser { Email = "alice@example.com", UserName = "alice" };
        alice.Logins.Add(new UserLoginInfo("Google", "111", "Google"));
        Assert.True((await store.CreateAsync(alice, CancellationToken.None)).Succeeded);
        Assert.Equal(alice.Id, await LoginReservationFor("Google", "111"));

        var bob = new TestUser { Email = "bob@example.com", UserName = "bob" };
        bob.Logins.Add(new UserLoginInfo("Google", "111", "Google"));
        var result = await store.CreateAsync(bob, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "LoginAlreadyAssociated");
        Assert.Equal(1, await UserDocumentCount());
        Assert.Null(await ReservationFor("bob@example.com"));
        Assert.Null(await UserNameReservationFor("bob"));
    }
}
