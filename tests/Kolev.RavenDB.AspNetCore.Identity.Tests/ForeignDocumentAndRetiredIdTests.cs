using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// An ID of another collection is never taken for a user or role, releasing a removed user's or role's values never
/// touches one created again with its ID, and a retired role ID's document can still be deleted.
/// </summary>
public class ForeignDocumentAndRetiredIdTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private static RavenRoleStore<TestRole, TestUser> RoleStore(AsyncServiceScope scope) =>
        (RavenRoleStore<TestRole, TestUser>)scope.ServiceProvider.GetRequiredService<IRoleStore<TestRole>>();

    private static RavenUserStore<TestUser> UserStoreOf(AsyncServiceScope scope) =>
        (RavenUserStore<TestUser>)scope.ServiceProvider.GetRequiredService<IUserStore<TestUser>>();

    private async Task<CompareExchangeValue<string>?> CompareExchangeValueOf(string key) =>
        await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(key));

    private async Task<bool> ExistsAsync(string id)
    {
        using var session = Store.OpenAsyncSession();
        return await session.Advanced.ExistsAsync(id);
    }

    private async Task<T?> LoadOutsideTheStoreAsync<T>(string id) where T : class
    {
        using var session = Store.OpenAsyncSession();
        return await session.LoadAsync<T>(id);
    }

    private async Task PutOutsideTheStoreAsync(object document, string id)
    {
        using var session = Store.OpenAsyncSession();
        await session.StoreAsync(document, id);
        await session.SaveChangesAsync();
    }

    private async Task DeleteOutsideTheStoreAsync(string id)
    {
        using var session = Store.OpenAsyncSession();
        session.Delete(id);
        await session.SaveChangesAsync();
    }

    private static bool UrlHas(BeforeRequestEventArgs args, string text) =>
        Uri.UnescapeDataString(args.Url).Contains(text, StringComparison.OrdinalIgnoreCase);

    /// <summary>Runs <paramref name="race"/> once, before the first request matching <paramref name="match"/>.</summary>
    private IDisposable Race(Func<BeforeRequestEventArgs, bool> match, Func<Task> race)
    {
        var executor = Store.GetRequestExecutor();
        var raced = false;

        void OnBefore(object? sender, BeforeRequestEventArgs args)
        {
            if (raced || !match(args))
            {
                return;
            }

            raced = true;
            race().GetAwaiter().GetResult();
        }

        executor.OnBeforeRequest += OnBefore;
        return new Unsubscribe(() => executor.OnBeforeRequest -= OnBefore);
    }

    private sealed class Unsubscribe(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    // --- IDs of another collection ---

    [Fact]
    public async Task FindRoleById_WithAUserId_ReturnsNull()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");

        await using var scope = NewScope();
        Assert.Null(await Roles(scope).FindByIdAsync(userId));
    }

    [Fact]
    public async Task DeleteRole_WithAUserId_LeavesTheUserAlone()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var user = (await LoadFresh(userId))!;

        await using (var scope = NewScope())
        {
            // A copy with everything a role check could compare: the user's ID and stamp.
            var notARole = new TestRole { Id = userId, Name = "Admin", ConcurrencyStamp = user.ConcurrencyStamp };
            var result = await Roles(scope).DeleteAsync(notARole);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        }

        Assert.True(await ExistsAsync(userId));
        Assert.Null(await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor(userId)));
    }

    [Fact]
    public async Task UpdateRole_WithAUserId_LeavesTheUserAlone()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var user = (await LoadFresh(userId))!;

        await using (var scope = NewScope())
        {
            var notARole = new TestRole { Id = userId, Name = "Admin", ConcurrencyStamp = user.ConcurrencyStamp };
            var result = await Roles(scope).UpdateAsync(notARole);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        }

        Assert.Equal("alice@example.com", (await LoadFresh(userId))!.Email);
    }

    [Fact]
    public async Task FindAndDeleteUser_WithARoleId_LeaveTheRoleAlone()
    {
        var role = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(role));
        }

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.Null(await users.FindByIdAsync(role.Id!));
            var notAUser = new TestUser { Id = role.Id, UserName = "x", ConcurrencyStamp = role.ConcurrencyStamp };
            Assert.False((await users.DeleteAsync(notAUser)).Succeeded);
        }

        Assert.NotNull(await LoadOutsideTheStoreAsync<TestRole>(role.Id!));
    }

    [Fact]
    public async Task GetRoles_SkipsAListedIdOfAnotherCollection()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var otherId = await CreateUserAsync("bob@example.com", userName: "bob");
        await Store.Operations.SendAsync(new PatchOperation(userId, null,
            new PatchRequest { Script = "this.Roles = [args.id];", Values = { ["id"] = otherId } }));

        await using var scope = NewScope();
        var users = Users(scope);
        Assert.Empty(await users.GetRolesAsync((await users.FindByIdAsync(userId))!));
    }

    // --- Releasing values of removed users and roles ---

    [Fact]
    public async Task ReleaseReservationsOfRemovedRole_RacingACreateWithThatId_LeavesTheNewRoleWorking()
    {
        // Saved, then removed, outside the store: it never had a stamp value.
        await PutOutsideTheStoreAsync(new TestRole { Name = "Admin", NormalizedName = "ADMIN" }, "TestRoles/admin");
        await DeleteOutsideTheStoreAsync("TestRoles/admin");

        // The create commits after the existence check, right before the roles/ scan.
        await using (var scope = NewScope())
        using (Race(a => UrlHas(a, "cmpxchg") && UrlHas(a, "startsWith"), async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Roles(other).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" }));
               }))
        {
            Assert.Equal(0, await RoleStore(scope).ReleaseReservationsOfRemovedRoleAsync("TestRoles/admin"));
        }

        await using (var scope = NewScope())
        {
            var role = (await Roles(scope).FindByIdAsync("TestRoles/admin"))!;
            Assert.Equal(role.ConcurrencyStamp,
                (await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor(role.Id!)))!.Value);
            Assert.Equal("TestRoles/admin", (await Roles(scope).FindByNameAsync("Admin"))?.Id);
            role.Description = "changed";
            AssertSucceeded(await Roles(scope).UpdateAsync(role));
        }
    }

    [Fact]
    public async Task ReleaseReservationsOfRemovedUser_RacingACreateWithThatId_LeavesTheNewUserWorking()
    {
        // Saved, then removed, outside the store: it never had reservations or a stamp value.
        await PutOutsideTheStoreAsync(new TestUser { Email = "old@example.com", UserName = "old" }, "TestUsers/alice");
        await DeleteOutsideTheStoreAsync("TestUsers/alice");

        // The create commits after the existence check, right before the scan.
        await using (var scope = NewScope())
        using (Race(a => UrlHas(a, "cmpxchg") && UrlHas(a, "startsWith"), async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Users(other).CreateAsync(
                       new TestUser { Id = "TestUsers/alice", Email = "alice@example.com", UserName = "alice" }));
               }))
        {
            Assert.Equal(0, await UserStoreOf(scope).ReleaseReservationsOfRemovedUserAsync("TestUsers/alice"));
        }

        Assert.Equal("TestUsers/alice", await ReservationFor("alice@example.com"));
        Assert.Equal("TestUsers/alice", await UserNameReservationFor("alice"));
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = (await users.FindByEmailAsync("alice@example.com"))!;
            AssertSucceeded(await users.SetPhoneNumberAsync(user, "555-0100"));
        }
    }

    // --- Retired role IDs ---

    [Fact]
    public async Task RoleRestoredAfterItsDelete_CanBeDeletedAgain_AndItsIdStaysRetired()
    {
        var copy = new TestRole { Id = "TestRoles/admin", Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(copy));
        }

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByIdAsync("TestRoles/admin"))!));
        }

        // Restored, for example from a revision or a backup.
        await PutOutsideTheStoreAsync(copy, "TestRoles/admin");

        await using (var scope = NewScope())
        {
            var restored = (await Roles(scope).FindByIdAsync("TestRoles/admin"))!;

            // Updates stay blocked, with an error that says why: the ID is retired.
            restored.Description = "changed";
            var error = Assert.Single((await Roles(scope).UpdateAsync(restored)).Errors);
            Assert.Equal(RavenRoleStore<TestRole, TestUser>.RoleIdRetiredCode, error.Code);
            Assert.Contains("create it again", error.Description);

            restored = (await Roles(scope).FindByIdAsync("TestRoles/admin"))!;
            AssertSucceeded(await Roles(scope).DeleteAsync(restored));
        }

        Assert.False(await ExistsAsync("TestRoles/admin"));
        Assert.Equal("deleted",
            (await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor("TestRoles/admin")))!.Value);
    }

    [Fact]
    public async Task RoleRestoredAfterItsDelete_WithAStaleCopy_IsNotDeleted()
    {
        var copy = new TestRole { Id = "TestRoles/admin", Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(copy));
            AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByIdAsync("TestRoles/admin"))!));
        }

        await PutOutsideTheStoreAsync(new TestRole { Name = "Admin", NormalizedName = "ADMIN", ConcurrencyStamp = "restored" },
            "TestRoles/admin");

        await using (var scope = NewScope())
        {
            var result = await Roles(scope).DeleteAsync(copy);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        }

        Assert.True(await ExistsAsync("TestRoles/admin"));
    }

    [Fact]
    public async Task DeleteOfARemovedRoleWhoseCopyHasNoName_RetiresItsId()
    {
        await PutOutsideTheStoreAsync(new TestRole(), "TestRoles/nameless");
        TestRole copy;
        await using (var scope = NewScope())
        {
            copy = (await Roles(scope).FindByIdAsync("TestRoles/nameless"))!;
        }

        await DeleteOutsideTheStoreAsync("TestRoles/nameless");

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync(copy));
        }

        Assert.Equal("deleted",
            (await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor("TestRoles/nameless")))!.Value);
    }
}
