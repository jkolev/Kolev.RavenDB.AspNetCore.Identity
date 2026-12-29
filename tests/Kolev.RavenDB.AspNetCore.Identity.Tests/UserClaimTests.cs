using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class UserClaimTests : IdentityTestBase
{
    private async Task<IList<Claim>> ClaimsOf(string id)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        return await users.GetClaimsAsync((await users.FindByIdAsync(id))!);
    }

    private async Task ModifyAsync(string id, Func<UserManager<TestUser>, TestUser, Task<IdentityResult>> change)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        var result = await change(users, (await users.FindByIdAsync(id))!);
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
    }

    private static void AssertClaims(IEnumerable<Claim> actual, params (string Type, string Value)[] expected) =>
        Assert.Equal(
            expected.OrderBy(c => c.Type).ThenBy(c => c.Value),
            actual.Select(c => (c.Type, c.Value)).OrderBy(c => c.Type).ThenBy(c => c.Value));

    [Fact]
    public async Task AddClaims_RoundTripsThroughTheDatabase()
    {
        // Regression: List<Claim> saved fine but made the document unloadable.
        var id = await CreateUserAsync("alice@example.com");

        await ModifyAsync(id, (users, user) =>
            users.AddClaimsAsync(user, [new Claim(ClaimTypes.Role, "admin"), new Claim("department", "sales")]));

        AssertClaims(await ClaimsOf(id), (ClaimTypes.Role, "admin"), ("department", "sales"));
    }

    [Fact]
    public async Task ReplaceAndRemoveClaims_ArePersisted()
    {
        var id = await CreateUserAsync("alice@example.com");
        await ModifyAsync(id, (users, user) =>
            users.AddClaimsAsync(user, [new Claim("department", "sales"), new Claim("level", "1")]));

        await ModifyAsync(id, (users, user) =>
            users.ReplaceClaimAsync(user, new Claim("department", "sales"), new Claim("department", "support")));
        AssertClaims(await ClaimsOf(id), ("department", "support"), ("level", "1"));

        await ModifyAsync(id, (users, user) => users.RemoveClaimAsync(user, new Claim("level", "1")));
        AssertClaims(await ClaimsOf(id), ("department", "support"));
    }

    [Fact]
    public async Task SignInPrincipal_IncludesUserClaims()
    {
        var id = await CreateUserAsync("alice@example.com");
        await ModifyAsync(id, (users, user) => users.AddClaimAsync(user, new Claim("department", "sales")));

        await using var scope = NewScope();
        var users = Users(scope);
        Assert.True(users.SupportsUserClaim);

        var factory = scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>();
        var principal = await factory.CreateAsync((await users.FindByIdAsync(id))!);
        Assert.Contains(principal.Claims, c => c.Type == "department" && c.Value == "sales");
    }

    [Fact]
    public async Task GetUsersForClaim_MatchesTypeAndValueOfTheSameClaim()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        var bobId = await CreateUserAsync("bob@example.com");
        await ModifyAsync(aliceId, (users, user) =>
            users.AddClaimsAsync(user, [new Claim("role", "admin"), new Claim("department", "sales")]));
        await ModifyAsync(bobId, (users, user) => users.AddClaimAsync(user, new Claim("role", "sales")));

        // Build the auto-index first so results don't depend on indexing speed.
        await using (var warmup = NewScope())
        {
            await Users(warmup).GetUsersForClaimAsync(new Claim("role", "admin"));
        }

        WaitForIndexing(Store);

        await using var scope = NewScope();
        var users = Users(scope);
        Assert.Equal([aliceId], (await users.GetUsersForClaimAsync(new Claim("role", "admin"))).Select(u => u.Id));
        Assert.Equal([bobId], (await users.GetUsersForClaimAsync(new Claim("role", "sales"))).Select(u => u.Id));
        Assert.Equal([aliceId], (await users.GetUsersForClaimAsync(new Claim("department", "sales"))).Select(u => u.Id));
        Assert.Empty(await users.GetUsersForClaimAsync(new Claim("department", "admin")));
    }

    /// <summary>Document shape from when Claims was a List&lt;Claim&gt;.</summary>
    private class LegacyUserWithClaims
    {
        public string? Id { get; set; }
        public string Email { get; set; } = string.Empty;
        public string UserName { get; set; } = string.Empty;
        public List<Claim> Claims { get; set; } = new();
    }

    [Fact]
    public async Task LegacyDocumentWithSerializedClaimObjects_CanBeLoaded()
    {
        const string id = "TestUsers/legacy-claims";
        using (var session = Store.OpenAsyncSession())
        {
            var legacy = new LegacyUserWithClaims
            {
                Id = id, Email = "legacy@example.com", UserName = "legacy",
                Claims = { new Claim(ClaimTypes.Role, "admin") }
            };
            await session.StoreAsync(legacy);
            await session.SaveChangesAsync();
        }

        var loaded = await LoadFresh(id);
        var claim = Assert.Single(loaded!.Claims);
        Assert.Equal(ClaimTypes.Role, claim.Type);
        Assert.Equal("admin", claim.Value);
    }
}
