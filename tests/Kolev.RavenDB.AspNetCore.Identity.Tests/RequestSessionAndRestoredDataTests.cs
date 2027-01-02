using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Sparrow.Json;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// A lookup never leaves a foreign document tracked by the request session, users saved again after a delete keep
/// working, releasing a removed role spares one created again with its ID, and failed creates report the real conflict.
/// </summary>
public class RequestSessionAndRestoredDataTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private static RavenRoleStore<TestRole, TestUser> RoleStore(AsyncServiceScope scope) =>
        (RavenRoleStore<TestRole, TestUser>)scope.ServiceProvider.GetRequiredService<IRoleStore<TestRole>>();

    private async Task<string?> CompareExchangeValueOf(string key) =>
        (await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(key)))?.Value;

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

    private async Task<(string Json, string? ChangeVector)> RawDocument(string id)
    {
        using var session = Store.OpenAsyncSession();
        var doc = await session.LoadAsync<BlittableJsonReaderObject>(id);
        return (doc.ToString(), session.Advanced.GetChangeVectorFor(doc));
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

    // --- Foreign documents and the request session ---

    [Fact]
    public async Task FindUserById_WithARoleId_ThenSavingTheRequestSession_LeavesTheRoleUntouched()
    {
        var role = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(role));
        }

        var before = await RawDocument(role.Id!);

        await using (var scope = NewScope())
        {
            Assert.Null(await Users(scope).FindByIdAsync(role.Id!));
            Assert.False(RequestSession(scope).Advanced.IsLoaded(role.Id!));
            // As an app does at the end of a request.
            await RequestSession(scope).SaveChangesAsync();
        }

        var after = await RawDocument(role.Id!);
        Assert.Equal(before.ChangeVector, after.ChangeVector);
        Assert.DoesNotContain("UserName", after.Json);
    }

    [Fact]
    public async Task FindUserById_WithARoleIdTheSessionTracksAsARole_ReturnsNull()
    {
        var role = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(role));
        }

        await using (var scope = NewScope())
        {
            Assert.NotNull(await RequestSession(scope).LoadAsync<TestRole>(role.Id!));
            Assert.Null(await Users(scope).FindByIdAsync(role.Id!));
        }
    }

    [Fact]
    public async Task FindUserById_StillTracksTheUserInTheRequestSession()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");

        await using var scope = NewScope();
        var user = await Users(scope).FindByIdAsync(userId);
        Assert.NotNull(user);
        Assert.True(RequestSession(scope).Advanced.IsLoaded(userId));
        Assert.Same(user, await Users(scope).FindByIdAsync(userId));
    }

    // --- Users saved again after a delete ---

    [Fact]
    public async Task UserSavedAgainAfterADelete_CanBeUpdatedAndDeleted()
    {
        const string userId = "TestUsers/seeded";
        var stampKey = Conventions.ConcurrencyStampCompareExchangeKeyFor(userId);
        await PutOutsideTheStoreAsync(new TestUser { Email = "a@example.com", UserName = "a" }, userId);
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).DeleteAsync((await Users(scope).FindByIdAsync(userId))!));
        }

        Assert.Equal("deleted", await CompareExchangeValueOf(stampKey));

        // The seeder runs again.
        await PutOutsideTheStoreAsync(new TestUser { Email = "a@example.com", UserName = "a" }, userId);

        TestUser staleCopy;
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            staleCopy = (await users.FindByIdAsync(userId))!;
        }

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = (await users.FindByIdAsync(userId))!;
            AssertSucceeded(await users.SetPhoneNumberAsync(user, "555-0100"));
            Assert.Equal(user.ConcurrencyStamp, await CompareExchangeValueOf(stampKey));
        }

        // The stamp value is a real one again, so an older copy fails.
        await using (var scope = NewScope())
        {
            var result = await Users(scope).SetPhoneNumberAsync(staleCopy, "555-0199");
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        }

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).DeleteAsync((await Users(scope).FindByIdAsync(userId))!));
        }

        Assert.Null(await LoadFresh(userId));
    }

    [Fact]
    public async Task UserSavedAgainAfterADelete_CanBeDeletedWithoutAnUpdate()
    {
        const string userId = "TestUsers/seeded";
        await PutOutsideTheStoreAsync(new TestUser { Email = "a@example.com", UserName = "a" }, userId);
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).DeleteAsync((await Users(scope).FindByIdAsync(userId))!));
        }

        await PutOutsideTheStoreAsync(new TestUser { Email = "a@example.com", UserName = "a" }, userId);

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).DeleteAsync((await Users(scope).FindByIdAsync(userId))!));
        }

        Assert.Null(await LoadFresh(userId));
        // Deleted by index, so an update racing the delete fails; user IDs can be reused.
        Assert.Null(await CompareExchangeValueOf(Conventions.ConcurrencyStampCompareExchangeKeyFor(userId)));
    }

    // --- Releasing a removed role ---

    [Fact]
    public async Task ReleaseReservationsOfRemovedRole_RacingACreateWithThatId_KeepsTheNewRolesMembers()
    {
        await PutOutsideTheStoreAsync(new TestRole { Name = "Admin", NormalizedName = "ADMIN" }, "TestRoles/admin");
        await DeleteOutsideTheStoreAsync("TestRoles/admin");
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");

        // The role is created, and gets a member, after the existence check.
        await using (var scope = NewScope())
        using (Race(a => UrlHas(a, "cmpxchg") && UrlHas(a, "startsWith"), async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Roles(other).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" }));
                   var users = Users(other);
                   AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
               }))
        {
            await RoleStore(scope).ReleaseReservationsOfRemovedRoleAsync("TestRoles/admin");
        }

        Assert.Equal(["TestRoles/admin"], (await LoadFresh(userId))!.Roles);
    }

    [Fact]
    public async Task ReleaseReservationsOfRemovedRole_WithoutARace_StillRemovesItFromUsers()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" }));
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }

        await DeleteOutsideTheStoreAsync("TestRoles/admin");

        await using (var scope = NewScope())
        {
            // Running it twice: the second run finds the ID already retired, which isn't a new role.
            Assert.Equal(2, await RoleStore(scope).ReleaseReservationsOfRemovedRoleAsync("TestRoles/admin"));
            await Store.Operations.SendAsync(new Raven.Client.Documents.Operations.PatchOperation(userId, null,
                new Raven.Client.Documents.Operations.PatchRequest { Script = "this.Roles = ['TestRoles/admin'];" }));
            Assert.Equal(0, await RoleStore(scope).ReleaseReservationsOfRemovedRoleAsync("TestRoles/admin"));
        }

        Assert.Empty((await LoadFresh(userId))!.Roles);
    }

    // --- Failed creates report the real conflict ---

    [Fact]
    public async Task CreateUser_LosingItsPresetId_WithAStaleEmailReservation_ReportsDuplicateUserId()
    {
        // The email's reservation still points at a user removed outside the store.
        var removedId = await CreateUserAsync("a@example.com", userName: "old");
        await DeleteOutsideTheStoreAsync(removedId);

        IdentityResult result;
        await using (var scope = NewScope())
        // Another create takes the ID after this one read it as free.
        using (Race(a => UrlHas(a, "bulk_docs"), async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Users(other).CreateAsync(
                       new TestUser { Id = "TestUsers/preset", Email = "b@example.com", UserName = "b" }));
               }))
        {
            result = await Users(scope).CreateAsync(
                new TestUser { Id = "TestUsers/preset", Email = "a@example.com", UserName = "a" });
        }

        var error = Assert.Single(result.Errors);
        Assert.Equal(RavenUserStore<TestUser>.DuplicateUserIdCode, error.Code);
    }

    [Fact]
    public async Task CreateRole_LosingItsPresetId_WithAStaleNameReservation_ReportsDuplicateRoleId()
    {
        // The name's reservation still points at a role removed outside the store.
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/old", Name = "Admin" }));
        }

        await DeleteOutsideTheStoreAsync("TestRoles/old");

        IdentityResult result;
        var writes = 0;
        await using (var scope = NewScope())
        // The first write is the stale-name check's barrier; the second is the create's save.
        using (Race(a => UrlHas(a, "bulk_docs") && ++writes == 2, async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Roles(other).CreateAsync(new TestRole { Id = "TestRoles/preset", Name = "Other" }));
               }))
        {
            result = await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/preset", Name = "Admin" });
        }

        var error = Assert.Single(result.Errors);
        Assert.Equal(RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode, error.Code);
    }
}
