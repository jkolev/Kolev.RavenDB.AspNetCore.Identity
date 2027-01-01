using Microsoft.AspNetCore.Identity;
using Raven.Client.Documents;
using Raven.Client.Documents.Linq;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class QueryableUserStoreTests : IdentityTestBase
{
    private static IRavenQueryable<TestUser> NonStale(IQueryable<TestUser> users) =>
        ((IRavenQueryable<TestUser>)users).Customize(x => x.WaitForNonStaleResults());

    [Fact]
    public async Task UserManager_ReportsQueryableUsers()
    {
        await using var scope = NewScope();
        Assert.True(Users(scope).SupportsQueryableUsers);
    }

    [Fact]
    public async Task Users_CanBeFilteredOrderedAndPaged()
    {
        await CreateUserAsync("carol@example.com");
        await CreateUserAsync("alice@example.com");
        await CreateUserAsync("bob@other.com");

        await using var scope = NewScope();
        var users = Users(scope);

        var all = await NonStale(users.Users).OrderBy(u => u.Email).Select(u => u.Email).ToListAsync();
        Assert.Equal(["alice@example.com", "bob@other.com", "carol@example.com"], all);

        var page = await users.Users
            .Where(u => u.Email.EndsWith("@example.com"))
            .OrderBy(u => u.Email)
            .Skip(1)
            .Take(1)
            .ToListAsync();
        Assert.Equal("carol@example.com", Assert.Single(page).Email);
    }

    [Fact]
    public async Task Users_ReflectsChangesAndDeletesOnceIndexed()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        var bobId = await CreateUserAsync("bob@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var alice = (await users.FindByIdAsync(aliceId))!;
            alice.DisplayName = "Alice";
            Assert.True((await users.UpdateAsync(alice)).Succeeded);
            Assert.True((await users.DeleteAsync((await users.FindByIdAsync(bobId))!)).Succeeded);
        }

        await using (var scope = NewScope())
        {
            var remaining = await NonStale(Users(scope).Users).ToListAsync();
            Assert.Equal("Alice", Assert.Single(remaining).DisplayName);
        }
    }

    [Fact]
    public async Task Users_EnumeratedSynchronously_Throws()
    {
        await CreateUserAsync("alice@example.com");

        await using var scope = NewScope();
        Assert.Throws<NotSupportedException>(() => Users(scope).Users.ToList());
    }
}
