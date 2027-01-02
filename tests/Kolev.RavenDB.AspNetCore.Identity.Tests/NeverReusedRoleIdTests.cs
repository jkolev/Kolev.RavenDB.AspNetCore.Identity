using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// A deleted role's ID is retired for good, so a user that still lists it (because the membership cleanup failed, or a
/// copy loaded earlier was saved) never gets another role through it.
/// </summary>
public class NeverReusedRoleIdTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private const string RoleId = "TestRoles/admin";

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private static RavenRoleStore<TestRole, TestUser> RoleStore(AsyncServiceScope scope) =>
        (RavenRoleStore<TestRole, TestUser>)scope.ServiceProvider.GetRequiredService<IRoleStore<TestRole>>();

    private async Task<string?> StampValueOf(string roleId) =>
        (await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(
            Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId))))?.Value;

    private async Task DeleteOutsideTheStoreAsync(string id)
    {
        using var session = Store.OpenAsyncSession();
        session.Delete(id);
        await session.SaveChangesAsync();
    }

    private async Task<string> CreateAdminWithMemberAsync(string roleId = RoleId)
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await using var scope = NewScope();
        AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = roleId, Name = "Admin" }));
        var users = Users(scope);
        AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        return userId;
    }

    private async Task DeleteAdminAsync()
    {
        await using var scope = NewScope();
        AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByIdAsync(RoleId))!));
    }

    private async Task AssertRetiredAsync(string roleId)
    {
        Assert.Equal("deleted", await StampValueOf(roleId));
        await using var scope = NewScope();
        var result = await Roles(scope).CreateAsync(new TestRole { Id = roleId, Name = "Replacement" });
        var error = Assert.Single(result.Errors);
        Assert.Equal(RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode, error.Code);
        Assert.Contains("aren't reused", error.Description);
    }

    /// <summary>Asserts the user isn't in a new role named Admin, and lists no role names.</summary>
    private async Task AssertGrantedNothingAsync(string userId)
    {
        await using var scope = NewScope();
        AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Name = "Admin" }));
        var users = Users(scope);
        var user = (await users.FindByIdAsync(userId))!;
        Assert.False(await users.IsInRoleAsync(user, "Admin"));
        Assert.Empty(await users.GetRolesAsync(user));
        Assert.Empty(await users.GetUsersInRoleAsync("Admin"));
    }

    [Fact]
    public async Task DeleteRole_RetiresItsId()
    {
        var userId = await CreateAdminWithMemberAsync();

        await DeleteAdminAsync();

        Assert.Empty((await LoadFresh(userId))!.Roles);
        await AssertRetiredAsync(RoleId);
        // The name is free again, for a role with a new ID.
        await AssertGrantedNothingAsync(userId);
    }

    [Fact]
    public async Task DeleteRole_WhenRemovingItFromUsersFails_StillSucceeds_AndTheLeftoverIdGrantsNothing()
    {
        var userId = await CreateAdminWithMemberAsync();

        var executor = Store.GetRequestExecutor();
        // The cleanup runs as a patch by query after the delete commits.
        var committed = false;
        void FailCleanup(object? sender, BeforeRequestEventArgs args)
        {
            if (args.Url.Contains("/bulk_docs", StringComparison.OrdinalIgnoreCase))
            {
                committed = true;
            }
            else if (committed && args.Url.Contains("/queries", StringComparison.OrdinalIgnoreCase))
            {
                throw new HttpRequestException("Simulated failure");
            }
        }

        executor.OnBeforeRequest += FailCleanup;
        try
        {
            await DeleteAdminAsync();
        }
        finally
        {
            executor.OnBeforeRequest -= FailCleanup;
        }

        Assert.Equal([RoleId], (await LoadFresh(userId))!.Roles);
        await AssertRetiredAsync(RoleId);
        await AssertGrantedNothingAsync(userId);
    }

    [Fact]
    public async Task StaleUserSave_AfterTheRoleIsDeleted_WritesTheIdBackButGrantsNothing()
    {
        var userId = await CreateAdminWithMemberAsync();

        // A long-running job holds a copy of the user, with the role, across the delete.
        await using var job = NewScope();
        var staleCopy = (await Users(job).FindByIdAsync(userId))!;

        await DeleteAdminAsync();
        Assert.Empty((await LoadFresh(userId))!.Roles);

        // The cleanup doesn't change the user's stamp, so this save succeeds and lists the ID again.
        AssertSucceeded(await Users(job).SetPhoneNumberAsync(staleCopy, "555-0100"));
        Assert.Equal([RoleId], (await LoadFresh(userId))!.Roles);

        await AssertRetiredAsync(RoleId);
        await AssertGrantedNothingAsync(userId);
    }

    [Fact]
    public async Task DeleteAsync_OfARoleRemovedOutsideTheStoreBeforeItHadAStampValue_RetiresItsId()
    {
        // Saved, then removed, outside the store: no stamp value was ever written.
        using (var session = Store.OpenAsyncSession())
        {
            await session.StoreAsync(new TestRole { Name = "Admin", NormalizedName = "ADMIN" }, RoleId);
            await session.SaveChangesAsync();
        }

        TestRole copy;
        await using (var scope = NewScope())
        {
            copy = (await Roles(scope).FindByIdAsync(RoleId))!;
        }

        await DeleteOutsideTheStoreAsync(RoleId);

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync(copy));
        }

        await AssertRetiredAsync(RoleId);
    }

    [Fact]
    public async Task DeleteAsync_CalledTwice_KeepsTheIdRetired()
    {
        await CreateAdminWithMemberAsync();
        TestRole copy;
        await using (var scope = NewScope())
        {
            copy = (await Roles(scope).FindByIdAsync(RoleId))!;
        }

        await DeleteAdminAsync();
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync(copy));
        }

        await AssertRetiredAsync(RoleId);
    }

    [Fact]
    public async Task ReleaseReservationsOfRemovedRole_RetiresItsId()
    {
        var userId = await CreateAdminWithMemberAsync();
        await DeleteOutsideTheStoreAsync(RoleId);

        await using (var scope = NewScope())
        {
            Assert.Equal(2, await RoleStore(scope).ReleaseReservationsOfRemovedRoleAsync(RoleId)); // name, stamp
        }

        Assert.Empty((await LoadFresh(userId))!.Roles);
        await AssertRetiredAsync(RoleId);

        // Running it again changes nothing.
        await using (var scope = NewScope())
        {
            Assert.Equal(0, await RoleStore(scope).ReleaseReservationsOfRemovedRoleAsync(RoleId));
        }

        Assert.Equal("deleted", await StampValueOf(RoleId));
    }

    [Fact]
    public async Task UpdateAsync_OfACopyOfADeletedRole_ReturnsConcurrencyFailure()
    {
        await CreateAdminWithMemberAsync();
        TestRole copy;
        await using (var scope = NewScope())
        {
            copy = (await Roles(scope).FindByIdAsync(RoleId))!;
        }

        await DeleteAdminAsync();

        await using (var scope = NewScope())
        {
            copy.Description = "changed";
            var result = await Roles(scope).UpdateAsync(copy);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        }

        Assert.Equal("deleted", await StampValueOf(RoleId));
    }
}
