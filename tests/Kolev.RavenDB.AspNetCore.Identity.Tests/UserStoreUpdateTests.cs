using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class UserStoreUpdateTests : IdentityTestBase
{
    /// <summary>Runs <see cref="BeforeSave"/> once, after UpdateAsync's checks and before its save is sent.</summary>
    private sealed class RacingUserStore(IAsyncDocumentSession session)
        : RavenUserStore<TestUser>(session, NullLogger<RavenUserStore<TestUser>>.Instance)
    {
        public Func<Task>? BeforeSave { get; set; }

        protected override IAsyncDocumentSession OpenClusterWideSession()
        {
            var writeSession = base.OpenClusterWideSession();
            writeSession.Advanced.OnBeforeStore += (_, _) =>
            {
                var race = BeforeSave;
                BeforeSave = null;
                // Task.Run keeps the blocking wait off xUnit's synchronization context.
                if (race != null)
                {
                    Task.Run(race).GetAwaiter().GetResult();
                }
            };
            return writeSession;
        }
    }

    [Fact]
    public async Task Update_WhenAnotherUpdateCommitsAfterTheStampCheck_ReturnsConcurrencyFailure()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using var scope = NewScope();
        var store = new RacingUserStore(RequestSession(scope));
        var user = await store.FindByIdAsync(id, CancellationToken.None);

        store.BeforeSave = async () =>
        {
            await using var otherScope = NewScope();
            var users = Users(otherScope);
            var fresh = await users.FindByIdAsync(id);
            Assert.True((await users.SetPhoneNumberAsync(fresh!, "111")).Succeeded);
        };

        user!.PhoneNumber = "222";
        var result = await store.UpdateAsync(user, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Equal("111", (await LoadFresh(id))!.PhoneNumber);
    }

    [Fact]
    public async Task AccessFailed_InParallel_CountsEverySuccessfulAttempt()
    {
        var id = await CreateUserAsync("alice@example.com");

        // Fewer than the default lockout threshold (5), which would reset the count.
        var results = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            await using var scope = NewScope();
            var users = Users(scope);
            var user = await users.FindByIdAsync(id);
            return await users.AccessFailedAsync(user!);
        })));

        var succeeded = results.Count(r => r.Succeeded);
        Assert.True(succeeded >= 1);
        Assert.All(results.Where(r => !r.Succeeded),
            r => Assert.Contains(r.Errors, e => e.Code == "ConcurrencyFailure"));
        Assert.Equal(succeeded, (await LoadFresh(id))!.AccessFailedCount);
    }

    [Fact]
    public async Task Update_RequestSessionSaveChangesAfterwards_DoesNotOverwriteLaterUpdates()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using var scopeA = NewScope();
        var usersA = Users(scopeA);
        var userA = await usersA.FindByIdAsync(id);
        Assert.True((await usersA.SetPhoneNumberAsync(userA!, "111")).Succeeded);

        await using (var scopeB = NewScope())
        {
            var usersB = Users(scopeB);
            var userB = await usersB.FindByIdAsync(id);
            userB!.DisplayName = "set by B";
            Assert.True((await usersB.UpdateAsync(userB)).Succeeded);
        }

        // The app's save-changes middleware at the end of request A.
        await RequestSession(scopeA).SaveChangesAsync();

        var stored = await LoadFresh(id);
        Assert.Equal("111", stored!.PhoneNumber);
        Assert.Equal("set by B", stored.DisplayName);
    }

    [Fact]
    public async Task Update_KeepsCustomMetadata()
    {
        var id = await CreateUserAsync("alice@example.com");
        var expires = DateTime.UtcNow.AddYears(1).ToString("O");

        using (var session = Store.OpenAsyncSession())
        {
            var user = await session.LoadAsync<TestUser>(id);
            var metadata = session.Advanced.GetMetadataFor(user);
            metadata["@expires"] = expires;
            metadata["Tenant"] = "acme";
            await session.SaveChangesAsync();
        }

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(id);
            Assert.True((await users.SetPhoneNumberAsync(user!, "111")).Succeeded);
        }

        using (var session = Store.OpenAsyncSession())
        {
            var user = await session.LoadAsync<TestUser>(id);
            var metadata = session.Advanced.GetMetadataFor(user);
            Assert.Equal("111", user.PhoneNumber);
            Assert.Equal(expires, metadata.GetString("@expires"));
            Assert.Equal("acme", metadata.GetString("Tenant"));
        }
    }

    [Fact]
    public async Task StampKey_FollowsTheUserFromCreateThroughUpdateToDelete()
    {
        var id = await CreateUserAsync("alice@example.com");
        Assert.Equal((await LoadFresh(id))!.ConcurrencyStamp, await StampFor(id));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(id);
            Assert.True((await users.SetPhoneNumberAsync(user!, "111")).Succeeded);
        }

        Assert.Equal((await LoadFresh(id))!.ConcurrencyStamp, await StampFor(id));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.True((await users.DeleteAsync((await users.FindByIdAsync(id))!)).Succeeded);
        }

        Assert.Null(await StampFor(id));
    }

    [Fact]
    public async Task Update_UserWithoutStampKey_SucceedsAndCreatesIt()
    {
        var id = await CreateUserAsync("alice@example.com");
        var key = Conventions.ConcurrencyStampCompareExchangeKeyFor(id);
        var existing = await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(key));
        await Store.Operations.SendAsync(new DeleteCompareExchangeValueOperation<string>(key, existing.Index));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(id);
            Assert.True((await users.SetPhoneNumberAsync(user!, "111")).Succeeded);
        }

        Assert.Equal((await LoadFresh(id))!.ConcurrencyStamp, await StampFor(id));
    }

    private async Task<string?> StampFor(string userId)
    {
        var result = await Store.Operations.SendAsync(
            new GetCompareExchangeValueOperation<string>(Conventions.ConcurrencyStampCompareExchangeKeyFor(userId)));
        return result?.Value;
    }
}
