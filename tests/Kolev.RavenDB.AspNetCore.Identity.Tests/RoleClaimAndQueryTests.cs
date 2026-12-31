using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents;
using Raven.Client.Documents.Linq;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class RoleClaimAndQueryTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private async Task<string> CreateRoleAsync(string name)
    {
        await using var scope = NewScope();
        var role = new TestRole { Name = name };
        var result = await Roles(scope).CreateAsync(role);
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        return role.Id!;
    }

    private async Task<IList<Claim>> ClaimsOfRole(string name)
    {
        await using var scope = NewScope();
        var roles = Roles(scope);
        return await roles.GetClaimsAsync((await roles.FindByNameAsync(name))!);
    }

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    [Fact]
    public async Task RoleManager_ReportsRoleClaimsAndQueryableRoles()
    {
        await using var scope = NewScope();
        Assert.True(Roles(scope).SupportsRoleClaims);
        Assert.True(Roles(scope).SupportsQueryableRoles);
    }

    [Fact]
    public async Task AddClaim_IsSavedWithTheRole()
    {
        await CreateRoleAsync("Admin");

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var role = (await roles.FindByNameAsync("Admin"))!;
            AssertSucceeded(await roles.AddClaimAsync(role, new Claim("permission", "users.read")));
            AssertSucceeded(await roles.AddClaimAsync(role, new Claim("permission", "users.write")));
        }

        var claims = await ClaimsOfRole("Admin");
        Assert.Equal(["users.read", "users.write"], claims.Select(c => c.Value));
        Assert.All(claims, c => Assert.Equal("permission", c.Type));
    }

    [Fact]
    public async Task RemoveClaim_RemovesEveryMatchingClaimAndKeepsTheOthers()
    {
        await CreateRoleAsync("Admin");
        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var role = (await roles.FindByNameAsync("Admin"))!;
            AssertSucceeded(await roles.AddClaimAsync(role, new Claim("permission", "users.read")));
            AssertSucceeded(await roles.AddClaimAsync(role, new Claim("permission", "users.read")));
            AssertSucceeded(await roles.AddClaimAsync(role, new Claim("permission", "USERS.READ")));
        }

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var role = (await roles.FindByNameAsync("Admin"))!;
            AssertSucceeded(await roles.RemoveClaimAsync(role, new Claim("permission", "users.read")));
        }

        // Claims compare ordinally, as in EF Core Identity.
        Assert.Equal(["USERS.READ"], (await ClaimsOfRole("Admin")).Select(c => c.Value));
    }

    [Fact]
    public async Task AddClaim_OnAStaleCopy_ReturnsConcurrencyFailureAndKeepsTheNewerClaims()
    {
        await CreateRoleAsync("Admin");

        await using var staleScope = NewScope();
        var staleRoles = Roles(staleScope);
        var stale = (await staleRoles.FindByNameAsync("Admin"))!;

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            AssertSucceeded(await roles.AddClaimAsync((await roles.FindByNameAsync("Admin"))!,
                new Claim("permission", "first")));
        }

        var result = await staleRoles.AddClaimAsync(stale, new Claim("permission", "second"));

        Assert.Contains(result.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Equal(["first"], (await ClaimsOfRole("Admin")).Select(c => c.Value));
    }

    [Fact]
    public async Task SignInPrincipal_IncludesTheClaimsOfTheUsersRoles()
    {
        await CreateRoleAsync("Admin");
        await CreateRoleAsync("Editor");
        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            AssertSucceeded(await roles.AddClaimAsync((await roles.FindByNameAsync("Admin"))!,
                new Claim("permission", "users.write")));
            AssertSucceeded(await roles.AddClaimAsync((await roles.FindByNameAsync("Editor"))!,
                new Claim("permission", "posts.write")));
        }

        var userId = await CreateUserAsync("alice@example.com");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }

        await using (var scope = NewScope())
        {
            var user = (await Users(scope).FindByIdAsync(userId))!;
            var factory = scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>();
            var principal = await factory.CreateAsync(user);

            Assert.True(principal.IsInRole("Admin"));
            Assert.True(principal.HasClaim("permission", "users.write"));
            Assert.False(principal.HasClaim("permission", "posts.write"));
        }
    }

    [Fact]
    public async Task Roles_CanBeQueried()
    {
        await CreateRoleAsync("Admin");
        await CreateRoleAsync("Editor");
        await CreateRoleAsync("Viewer");

        await using var scope = NewScope();
        var query = (IRavenQueryable<TestRole>)Roles(scope).Roles;

        var all = await query.Customize(x => x.WaitForNonStaleResults())
            .OrderBy(r => r.Name)
            .ToListAsync();
        Assert.Equal(["Admin", "Editor", "Viewer"], all.Select(r => r.Name));

        var filtered = await Roles(scope).Roles
            .Where(r => r.NormalizedName != "VIEWER")
            .OrderByDescending(r => r.Name)
            .Take(1)
            .ToListAsync();
        Assert.Equal(["Editor"], filtered.Select(r => r.Name));
    }

    [Fact]
    public async Task Roles_DoesNotListADeletedRoleOnceIndexed()
    {
        await CreateRoleAsync("Admin");
        await CreateRoleAsync("Editor");
        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            AssertSucceeded(await roles.DeleteAsync((await roles.FindByNameAsync("Editor"))!));
        }

        await using (var scope = NewScope())
        {
            var names = await ((IRavenQueryable<TestRole>)Roles(scope).Roles)
                .Customize(x => x.WaitForNonStaleResults())
                .Select(r => r.Name)
                .ToListAsync();
            Assert.Equal(["Admin"], names);
        }
    }
}
