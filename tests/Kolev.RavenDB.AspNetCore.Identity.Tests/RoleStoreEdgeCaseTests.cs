using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents.Operations;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>Same-request lookups, delete retries, failed renames and invalid role names.</summary>
public class RoleStoreEdgeCaseTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private async Task<string> CreateRoleAsync(string name)
    {
        await using var scope = NewScope();
        var role = new TestRole { Name = name };
        Assert.True((await Roles(scope).CreateAsync(role)).Succeeded);
        return role.Id!;
    }

    private async Task AddToRolesAsync(string userId, params string[] roles)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        var result = await users.AddToRolesAsync((await users.FindByIdAsync(userId))!, roles);
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
    }

    /// <summary>Deletes the role document directly, leaving users' memberships behind.</summary>
    private async Task DeleteRoleDocumentAsync(string roleId)
    {
        using var session = Store.OpenAsyncSession();
        session.Delete(roleId);
        await session.SaveChangesAsync();
    }

    [Fact]
    public async Task CreateRole_ThenUseItInTheSameRequest_FindsIt()
    {
        var userId = await CreateUserAsync("alice@example.com");

        await using var scope = NewScope();
        var roles = Roles(scope);
        var role = new TestRole { Name = "Admin" };
        // RoleValidator looks the name up first, in this request's session.
        Assert.True((await roles.CreateAsync(role)).Succeeded);

        Assert.True(await roles.RoleExistsAsync("Admin"));
        Assert.Equal("Admin", (await roles.FindByIdAsync(role.Id!))?.Name);

        var users = Users(scope);
        var user = await users.FindByIdAsync(userId);
        Assert.True((await users.AddToRoleAsync(user!, "Admin")).Succeeded);
        Assert.True(await users.IsInRoleAsync(user!, "Admin"));
    }

    [Fact]
    public async Task Delete_RoleAlreadyDeleted_RemovesItFromUsersAndSucceeds()
    {
        var roleId = await CreateRoleAsync("Admin");
        var userId = await CreateUserAsync("alice@example.com");
        await AddToRolesAsync(userId, "Admin");

        TestRole copy;
        await using (var scope = NewScope())
        {
            copy = (await Roles(scope).FindByIdAsync(roleId))!;
        }

        // As if an earlier delete removed the role, then its membership cleanup failed.
        await DeleteRoleDocumentAsync(roleId);
        Assert.Equal(["admin"], (await LoadFresh(userId))!.Roles);

        await using (var scope = NewScope())
        {
            var result = await Roles(scope).DeleteAsync(copy);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Empty((await LoadFresh(userId))!.Roles);
    }

    [Theory]
    [InlineData("Admins", "DuplicateRoleName")] // Rejected by RoleValidator: the name is taken.
    [InlineData("Writers", RavenRoleStore<TestRole, TestUser>.RoleRenameNotSupportedCode)] // Rejected by the store.
    public async Task Delete_AfterFailedRename_RemovesTheDeletedRoleFromUsers(string newName, string expectedError)
    {
        var editorsId = await CreateRoleAsync("Editors");
        await CreateRoleAsync("Admins");
        var userId = await CreateUserAsync("alice@example.com");
        await AddToRolesAsync(userId, "Editors", "Admins");

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var editors = await roles.FindByIdAsync(editorsId);
            await roles.SetRoleNameAsync(editors!, newName);
            Assert.Contains((await roles.UpdateAsync(editors!)).Errors, e => e.Code == expectedError);

            // The instance still carries the rejected name.
            Assert.True((await roles.DeleteAsync(editors!)).Succeeded);
            Assert.True(await roles.RoleExistsAsync("Admins"));
        }

        Assert.Equal(["admins"], (await LoadFresh(userId))!.Roles);
    }

    [Fact]
    public async Task IsInRole_RoleDocumentGone_ReturnsFalseLikeGetRoles()
    {
        var roleId = await CreateRoleAsync("Admin");
        var userId = await CreateUserAsync("alice@example.com");
        await AddToRolesAsync(userId, "Admin");
        await DeleteRoleDocumentAsync(roleId);

        await using var scope = NewScope();
        var users = Users(scope);
        var user = await users.FindByIdAsync(userId);
        Assert.Equal(["admin"], user!.Roles);
        Assert.False(await users.IsInRoleAsync(user, "Admin"));
        Assert.Empty(await users.GetRolesAsync(user));
    }

    [Theory]
    [InlineData("Ops/")]
    [InlineData("Ops|")]
    public async Task Create_NameEndingInIdGenerationCharacter_ReturnsInvalidRoleName(string name)
    {
        await using (var scope = NewScope())
        {
            var result = await Roles(scope).CreateAsync(new TestRole { Name = name });
            Assert.False(result.Succeeded);
            Assert.Contains(result.Errors, e => e.Code == "InvalidRoleName");
        }

        var stats = await Store.Maintenance.SendAsync(new GetCollectionStatisticsOperation());
        Assert.False(stats.Collections.ContainsKey(Store.Conventions.GetCollectionName(typeof(TestRole))));
    }
}
