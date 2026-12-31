using Raven.Client.Documents.Operations.CompareExchange;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class RoleStoreTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private async Task<string> CreateRoleAsync(string name, string? description = null)
    {
        await using var scope = NewScope();
        var role = new TestRole { Name = name, Description = description };
        var result = await Roles(scope).CreateAsync(role);
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        return role.Id!;
    }

    private async Task<string?> RoleNameReservationFor(string name)
    {
        var result = await Store.Operations.SendAsync(
            new GetCompareExchangeValueOperation<string>(Conventions.RoleNameCompareExchangeKeyFor(name)));
        return result?.Value;
    }

    private async Task<TestRole?> LoadRole(string id)
    {
        using var session = Store.OpenAsyncSession();
        return await session.LoadAsync<TestRole>(id);
    }

    [Fact]
    public async Task Create_StoresRoleWithGeneratedIdAndNameReservation_AndFindsItByNameAndId()
    {
        var id = await CreateRoleAsync("Admin");

        Assert.StartsWith(Conventions.CollectionNameWithSeparator<TestRole>(Store), id);
        Assert.NotEqual(Conventions.CollectionNameWithSeparator<TestRole>(Store) + "admin", id);
        Assert.Equal(id, await RoleNameReservationFor("ADMIN"));

        await using var scope = NewScope();
        var roles = Roles(scope);
        Assert.Equal("Admin", (await roles.FindByNameAsync("admin"))?.Name);
        Assert.Equal("Admin", (await roles.FindByIdAsync(id))?.Name);
        Assert.True(await roles.RoleExistsAsync("ADMIN"));
        Assert.False(await roles.RoleExistsAsync("Editor"));
    }

    [Fact]
    public async Task Create_DuplicateName_ReturnsDuplicateRoleName()
    {
        var id = await CreateRoleAsync("Admin", "original");

        await using var scope = NewScope();
        var result = await Roles(scope).CreateAsync(new TestRole { Name = "ADMIN" });

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "DuplicateRoleName");
        Assert.Equal("original", (await LoadRole(id))!.Description);
    }

    [Fact]
    public async Task Create_DuplicateNamePastTheValidator_ReturnsDuplicateRoleNameAndKeepsTheOriginal()
    {
        var id = await CreateRoleAsync("Admin", "original");

        // Straight to the store, as if another request created the role after this one's validator ran.
        await using var scope = NewScope();
        var store = scope.ServiceProvider.GetRequiredService<IRoleStore<TestRole>>();
        var duplicate = new TestRole { Name = "Admin", NormalizedName = "ADMIN", Description = "duplicate" };
        var result = await store.CreateAsync(duplicate, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "DuplicateRoleName");
        Assert.Null(duplicate.Id);
        Assert.Equal("original", (await LoadRole(id))!.Description);
    }

    [Fact]
    public async Task Update_ChangesPropertiesAndDisplayNameCase()
    {
        var id = await CreateRoleAsync("Admin");

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var role = await roles.FindByIdAsync(id);
            role!.Description = "Full access";
            // SetRoleNameAsync only changes the instance; UpdateAsync saves it.
            await roles.SetRoleNameAsync(role, "ADMIN");
            Assert.True((await roles.UpdateAsync(role)).Succeeded);
        }

        var stored = await LoadRole(id);
        Assert.Equal("ADMIN", stored!.Name);
        Assert.Equal("Full access", stored.Description);
    }

    [Fact]
    public async Task Update_Rename_MovesTheReservationAndKeepsMembers()
    {
        var id = await CreateRoleAsync("Admin");
        var userId = await CreateUserAsync("alice@example.com");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.True((await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin")).Succeeded);
        }

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var role = await roles.FindByIdAsync(id);
            await roles.SetRoleNameAsync(role!, "Administrator");
            var result = await roles.UpdateAsync(role!);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal("Administrator", (await LoadRole(id))!.Name);
        Assert.Equal(id, await RoleNameReservationFor("ADMINISTRATOR"));
        Assert.Null(await RoleNameReservationFor("ADMIN"));

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            Assert.Null(await roles.FindByNameAsync("ADMIN"));
            Assert.Equal(id, (await roles.FindByNameAsync("ADMINISTRATOR"))?.Id);

            var users = Users(scope);
            var user = await users.FindByIdAsync(userId);
            Assert.Equal(["Administrator"], await users.GetRolesAsync(user!));
            Assert.True(await users.IsInRoleAsync(user!, "ADMINISTRATOR"));
            Assert.False(await users.IsInRoleAsync(user!, "ADMIN"));
        }

        // The old name is free again.
        Assert.NotEqual(id, await CreateRoleAsync("Admin"));
    }

    [Fact]
    public async Task Update_RenameToTakenName_ReturnsDuplicateRoleNameAtTheStore()
    {
        var adminId = await CreateRoleAsync("Admin");
        await CreateRoleAsync("Editor");

        // Straight to the store, past RoleValidator, as if the name was taken after validation.
        await using var scope = NewScope();
        var store = scope.ServiceProvider.GetRequiredService<IRoleStore<TestRole>>();
        var admin = await store.FindByIdAsync(adminId, CancellationToken.None);
        admin!.Name = "Editor";
        admin.NormalizedName = "EDITOR";
        var result = await store.UpdateAsync(admin, CancellationToken.None);

        Assert.Contains(result.Errors, e => e.Code == "DuplicateRoleName");
        Assert.Equal("Admin", (await LoadRole(adminId))!.Name);
        Assert.Equal(adminId, await RoleNameReservationFor("ADMIN"));
    }

    [Fact]
    public async Task UpdateAndDelete_WithStaleCopy_ReturnConcurrencyFailure()
    {
        var id = await CreateRoleAsync("Admin");

        await using var staleScope = NewScope();
        var staleRoles = Roles(staleScope);
        var staleCopy = await staleRoles.FindByIdAsync(id);

        await using (var otherScope = NewScope())
        {
            var roles = Roles(otherScope);
            var fresh = await roles.FindByIdAsync(id);
            fresh!.Description = "first";
            Assert.True((await roles.UpdateAsync(fresh)).Succeeded);
        }

        staleCopy!.Description = "second";
        var update = await staleRoles.UpdateAsync(staleCopy);
        var delete = await staleRoles.DeleteAsync(staleCopy);

        Assert.Contains(update.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Contains(delete.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Equal("first", (await LoadRole(id))!.Description);
    }

    [Fact]
    public async Task AddToRole_SavesMembership_AndRoleQueriesSeeIt()
    {
        var roleId = await CreateRoleAsync("Admin");
        var userId = await CreateUserAsync("alice@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var result = await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "admin");
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal([roleId], (await LoadFresh(userId))!.Roles);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(userId);
            Assert.Equal(["Admin"], await users.GetRolesAsync(user!));
            Assert.True(await users.IsInRoleAsync(user!, "ADMIN"));
            Assert.False(await users.IsInRoleAsync(user!, "Editor"));

            // The first query creates the auto-index; wait for it, then query again.
            await users.GetUsersInRoleAsync("Admin");
            WaitForIndexing(Store);
            Assert.Equal([userId], (await users.GetUsersInRoleAsync("Admin")).Select(u => u.Id));
        }
    }

    [Fact]
    public async Task AddToRole_RoleDoesNotExist_ThrowsAndSavesNothing()
    {
        var userId = await CreateUserAsync("alice@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(userId);
            await Assert.ThrowsAsync<InvalidOperationException>(() => users.AddToRoleAsync(user!, "Admin"));
        }

        Assert.Empty((await LoadFresh(userId))!.Roles);
    }

    [Fact]
    public async Task RemoveFromRole_RemovesMembership()
    {
        await CreateRoleAsync("Admin");
        var editorId = await CreateRoleAsync("Editor");
        var userId = await CreateUserAsync("alice@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(userId);
            Assert.True((await users.AddToRolesAsync(user!, ["Admin", "Editor"])).Succeeded);
            Assert.True((await users.RemoveFromRoleAsync(user!, "ADMIN")).Succeeded);
        }

        Assert.Equal([editorId], (await LoadFresh(userId))!.Roles);
    }

    [Fact]
    public async Task DeleteRole_RemovesItFromUsers_SoRecreatingItRestoresNoMembership()
    {
        var roleId = await CreateRoleAsync("Admin");
        var editorId = await CreateRoleAsync("Editor");
        var aliceId = await CreateUserAsync("alice@example.com");
        var bobId = await CreateUserAsync("bob@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.True((await users.AddToRolesAsync((await users.FindByIdAsync(aliceId))!, ["Admin", "Editor"]))
                .Succeeded);
            Assert.True((await users.AddToRoleAsync((await users.FindByIdAsync(bobId))!, "Admin")).Succeeded);
        }

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            Assert.True((await roles.DeleteAsync((await roles.FindByIdAsync(roleId))!)).Succeeded);
            Assert.Null(await roles.FindByIdAsync(roleId));
        }

        Assert.Equal([editorId], (await LoadFresh(aliceId))!.Roles);
        Assert.Empty((await LoadFresh(bobId))!.Roles);

        await CreateRoleAsync("Admin");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.False(await users.IsInRoleAsync((await users.FindByIdAsync(bobId))!, "ADMIN"));
        }
    }

    [Fact]
    public async Task UserPrincipal_HasRoleClaimWithDisplayName()
    {
        await CreateRoleAsync("Admin");
        var userId = await CreateUserAsync("alice@example.com");

        await using var scope = NewScope();
        var users = Users(scope);
        var user = await users.FindByIdAsync(userId);
        Assert.True((await users.AddToRoleAsync(user!, "Admin")).Succeeded);

        var factory = scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>();
        var principal = await factory.CreateAsync((await users.FindByIdAsync(userId))!);

        Assert.True(principal.IsInRole("Admin"));
    }
}

public class UserOnlyRegistrationTests : IdentityTestBase
{
    [Fact]
    public async Task UserManager_DoesNotClaimRoleSupport()
    {
        await using var scope = NewScope();
        var users = Users(scope);

        Assert.False(users.SupportsUserRole);
        await Assert.ThrowsAsync<NotSupportedException>(() => users.AddToRoleAsync(new TestUser(), "Admin"));
    }
}
