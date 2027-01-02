using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// Races between role deletes and user saves leave a deleted role's ID on a user. Role IDs are never reused, so
/// that ID must not grant a role recreated with the same name.
/// </summary>
public class RoleMembershipRaceTests : IdentityTestBase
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

    private async Task DeleteRoleAsync(string roleId)
    {
        await using var scope = NewScope();
        var roles = Roles(scope);
        Assert.True((await roles.DeleteAsync((await roles.FindByIdAsync(roleId))!)).Succeeded);
    }

    private async Task AssertNotInRoleAsync(string userId, string roleName)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        var user = await users.FindByIdAsync(userId);
        Assert.False(await users.IsInRoleAsync(user!, roleName.ToUpperInvariant()));
        Assert.DoesNotContain(roleName, await users.GetRolesAsync(user!));
        Assert.DoesNotContain(user!.Id, (await users.GetUsersInRoleAsync(roleName.ToUpperInvariant())).Select(u => u.Id));
    }

    private Task<CompareExchangeValue<string>?> StampFor(string roleId) =>
        Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(
            Conventions.RoleConcurrencyStampCompareExchangeKeyFor(roleId)))!;

    [Fact]
    public async Task StaleUserSaveAfterRoleDelete_FailsInsteadOfWritingTheIdBack()
    {
        var oldRoleId = await CreateRoleAsync("Admin");
        var userId = await CreateUserAsync("alice@example.com");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.True((await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin")).Succeeded);
        }

        // Request A holds the user, with the role, across the delete.
        await using var requestA = NewScope();
        var usersA = Users(requestA);
        var staleUser = await usersA.FindByIdAsync(userId);

        await DeleteRoleAsync(oldRoleId);
        Assert.Empty((await LoadFresh(userId))!.Roles);

        // The delete's cleanup changes the user's stamp, so this save can't write the old role ID back.
        var saved = await usersA.SetPhoneNumberAsync(staleUser!, "111");
        Assert.Contains(saved.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        Assert.Empty((await LoadFresh(userId))!.Roles);

        var newRoleId = await CreateRoleAsync("Admin");
        Assert.NotEqual(oldRoleId, newRoleId);
        await AssertNotInRoleAsync(userId, "Admin");
    }

    [Fact]
    public async Task AddToRoleRacingRoleDelete_LeavesAnIdThatTheRecreatedRoleDoesNotMatch()
    {
        var oldRoleId = await CreateRoleAsync("Admin");
        var userId = await CreateUserAsync("alice@example.com");

        // Request A adds the role in memory; the role is deleted before A saves (#5).
        await using var requestA = NewScope();
        var store = (IUserRoleStore<TestUser>)UserStore(requestA);
        var user = await store.FindByIdAsync(userId, CancellationToken.None);
        await store.AddToRoleAsync(user!, "ADMIN", CancellationToken.None);

        await DeleteRoleAsync(oldRoleId);

        Assert.True((await store.UpdateAsync(user!, CancellationToken.None)).Succeeded);
        Assert.Equal([oldRoleId], (await LoadFresh(userId))!.Roles);

        await CreateRoleAsync("Admin");
        await AssertNotInRoleAsync(userId, "Admin");
    }

    [Fact]
    public async Task RoleStamp_FollowsTheRoleFromCreateThroughRenameToDelete()
    {
        var roleId = await CreateRoleAsync("Admin");
        Assert.Equal((await LoadRole(roleId))!.ConcurrencyStamp, (await StampFor(roleId))?.Value);

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var role = await roles.FindByIdAsync(roleId);
            await roles.SetRoleNameAsync(role!, "Administrator");
            Assert.True((await roles.UpdateAsync(role!)).Succeeded);
        }

        Assert.Equal((await LoadRole(roleId))!.ConcurrencyStamp, (await StampFor(roleId))?.Value);

        await DeleteRoleAsync(roleId);
        Assert.Null(await StampFor(roleId));
        Assert.Null(await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(
            Conventions.RoleNameCompareExchangeKeyFor("ADMINISTRATOR"))));
    }

    /// <summary>Runs <see cref="BeforeSave"/> once, after UpdateAsync's checks and before its save is sent.</summary>
    private sealed class RacingRoleStore(IAsyncDocumentSession session)
        : RavenRoleStore<TestRole, TestUser>(session, NullLogger<RavenRoleStore<TestRole, TestUser>>.Instance)
    {
        public Func<Task>? BeforeSave { get; set; }

        protected override IAsyncDocumentSession OpenClusterWideSession()
        {
            var writeSession = base.OpenClusterWideSession();
            writeSession.Advanced.OnBeforeStore += (_, _) =>
            {
                var race = BeforeSave;
                BeforeSave = null;
                if (race != null)
                {
                    Task.Run(race).GetAwaiter().GetResult();
                }
            };
            return writeSession;
        }
    }

    [Fact]
    public async Task RoleUpdate_WhenAnotherUpdateCommitsAfterTheCheck_ReturnsConcurrencyFailure()
    {
        var roleId = await CreateRoleAsync("Admin");

        await using var scope = NewScope();
        var store = new RacingRoleStore(RequestSession(scope));
        var role = await store.FindByIdAsync(roleId, CancellationToken.None);

        store.BeforeSave = async () =>
        {
            await using var other = NewScope();
            var roles = Roles(other);
            var fresh = await roles.FindByIdAsync(roleId);
            fresh!.Description = "first";
            Assert.True((await roles.UpdateAsync(fresh)).Succeeded);
        };

        role!.Description = "second";
        var result = await store.UpdateAsync(role, CancellationToken.None);

        Assert.Contains(result.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Equal("first", (await LoadRole(roleId))!.Description);
    }

    private async Task<TestRole?> LoadRole(string id)
    {
        using var session = Store.OpenAsyncSession();
        return await session.LoadAsync<TestRole>(id);
    }
}
