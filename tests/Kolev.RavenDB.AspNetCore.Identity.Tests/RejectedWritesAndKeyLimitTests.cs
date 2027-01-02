using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Extensions;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// Rejected writes never reach the database later, restored roles grant nothing, values too long for a reservation
/// key fail validation, and conflicts report their real cause.
/// </summary>
public class RejectedWritesAndKeyLimitTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private static IRoleStore<TestRole> RoleStore(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<IRoleStore<TestRole>>();

    private async Task PutOutsideTheStoreAsync(object document, string id)
    {
        using var session = Store.OpenAsyncSession();
        await session.StoreAsync(document, id);
        await session.SaveChangesAsync();
    }

    private async Task<TestRole?> LoadRole(string id)
    {
        using var session = Store.OpenAsyncSession();
        return await session.LoadAsync<TestRole>(id);
    }

    private Task SetRolesOutsideTheStoreAsync(string userId, params string[] roles) =>
        Store.Operations.SendAsync(new PatchOperation(userId, null,
            new PatchRequest { Script = "this.Roles = args.roles;", Values = { ["roles"] = roles } }));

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

    // --- Users saved again after a delete ---

    [Fact]
    public async Task DeleteOfAReSavedUser_RacingAnUpdate_LeavesItDeleted()
    {
        const string userId = "TestUsers/seeded";
        await PutOutsideTheStoreAsync(new TestUser { Email = "a@example.com", UserName = "a" }, userId);
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).DeleteAsync((await Users(scope).FindByIdAsync(userId))!));
        }

        // The seeder runs again.
        await PutOutsideTheStoreAsync(new TestUser { Email = "a@example.com", UserName = "a" }, userId);

        TestUser forDelete;
        await using (var scope = NewScope())
        {
            forDelete = (await Users(scope).FindByIdAsync(userId))!;
        }

        IdentityResult? deleted = null;
        IdentityResult updated;
        var writes = 0;
        await using (var scope = NewScope())
        // The update's first write is its barrier; the delete commits right before its save.
        using (Race(a => UrlHas(a, "bulk_docs") && ++writes == 2, async () =>
               {
                   await using var other = NewScope();
                   deleted = await Users(other).DeleteAsync(forDelete);
               }))
        {
            var user = (await Users(scope).FindByIdAsync(userId))!;
            updated = await Users(scope).SetPhoneNumberAsync(user, "555-0100");
        }

        AssertSucceeded(deleted!);
        Assert.Contains(updated.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        Assert.Null(await LoadFresh(userId));
    }

    // --- Rejected updates and the request session ---

    [Fact]
    public async Task UserUpdateRejectedByTheStore_IsNotSavedByTheRequestSession()
    {
        await CreateUserAsync("taken@example.com", userName: "taken");
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var user = (await store.FindByIdAsync(userId, CancellationToken.None))!;
            user.Email = "taken@example.com";
            var result = await store.UpdateAsync(user, CancellationToken.None);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateEmail));
            Assert.False(RequestSession(scope).Advanced.IsLoaded(userId));
            // As an app does at the end of a request.
            await RequestSession(scope).SaveChangesAsync();
        }

        Assert.Equal("alice@example.com", (await LoadFresh(userId))!.Email);
    }

    [Fact]
    public async Task RoleUpdateRejectedByTheStore_IsNotSavedByTheRequestSession()
    {
        var editors = new TestRole { Name = "Editors" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Name = "Admin" }));
            AssertSucceeded(await Roles(scope).CreateAsync(editors));
        }

        await using (var scope = NewScope())
        {
            // Tracked by the request session, as a role from RoleManager.Roles is.
            var role = (await RequestSession(scope).LoadAsync<TestRole>(editors.Id!))!;
            role.Name = "Admin";
            role.NormalizedName = "ADMIN";
            var result = await RoleStore(scope).UpdateAsync(role, CancellationToken.None);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateRoleName));
            await RequestSession(scope).SaveChangesAsync();
        }

        Assert.Equal("Editors", (await LoadRole(editors.Id!))!.Name);
    }

    [Fact]
    public async Task Update_WhenTheRequestSessionTracksTheIdAsAnotherType_Succeeds()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var copy = (await LoadFresh(userId))!;

        await using var scope = NewScope();
        await RequestSession(scope).LoadAsync<TestRole>(userId);
        copy.PhoneNumber = "555-0100";
        // The store directly: UserManager's validators query the request session, which can't read the document
        // as a user while it tracks it as another type (see the README).
        AssertSucceeded(await UserStore(scope).UpdateAsync(copy, CancellationToken.None));
        Assert.Equal("555-0100", (await LoadFresh(userId))!.PhoneNumber);
    }

    // --- Restored roles grant nothing ---

    private async Task<string> RestoreDeletedAdminWithLeftoverMemberAsync()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var copy = new TestRole { Id = "TestRoles/admin", Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(copy));
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
            AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByIdAsync("TestRoles/admin"))!));
        }

        // The membership cleanup missed the user, and the role is restored.
        await SetRolesOutsideTheStoreAsync(userId, "TestRoles/admin");
        await PutOutsideTheStoreAsync(copy, "TestRoles/admin");
        return userId;
    }

    [Fact]
    public async Task RestoredRole_GrantsNothingAndIsNotFoundByName()
    {
        var userId = await RestoreDeletedAdminWithLeftoverMemberAsync();

        await using var scope = NewScope();
        var users = Users(scope);
        var user = (await users.FindByIdAsync(userId))!;
        Assert.Empty(await users.GetRolesAsync(user));
        Assert.False(await users.IsInRoleAsync(user, "Admin"));
        Assert.Empty(await users.GetUsersInRoleAsync("Admin"));
        Assert.Null(await Roles(scope).FindByNameAsync("Admin"));
        var principal = await scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>()
            .CreateAsync(user);
        Assert.False(principal.IsInRole("Admin"));

        var bob = (await users.FindByIdAsync(await CreateUserAsync("bob@example.com", userName: "bob")))!;
        await Assert.ThrowsAsync<InvalidOperationException>(() => users.AddToRoleAsync(bob, "Admin"));
    }

    [Fact]
    public async Task RestoredRole_CanStillBeFoundByIdAndDeleted_AndItsNameReused()
    {
        var userId = await RestoreDeletedAdminWithLeftoverMemberAsync();

        await using (var scope = NewScope())
        {
            var restored = await Roles(scope).FindByIdAsync("TestRoles/admin");
            Assert.NotNull(restored);
            AssertSucceeded(await Roles(scope).DeleteAsync(restored!));
        }

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Name = "Admin" }));
            var users = Users(scope);
            Assert.False(await users.IsInRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }
    }

    // --- Names too long for a reservation key ---

    [Fact]
    public async Task CreateUser_WithAUserNameTooLongForItsKey_ReturnsInvalidUserName()
    {
        await using var scope = NewScope();
        var result = await Users(scope).CreateAsync(new TestUser { Email = "x@example.com", UserName = new string('a', 600) });
        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.InvalidUserName));
        Assert.Equal(0, await UserDocumentCount());
    }

    [Fact]
    public async Task CreateUser_WithAUserNameThatJustFits_Succeeds()
    {
        // "usernames/" is 10 bytes, so 502 more make the longest key RavenDB accepts.
        await using var scope = NewScope();
        AssertSucceeded(await Users(scope).CreateAsync(
            new TestUser { Email = "x@example.com", UserName = new string('a', 502) }));
    }

    [Fact]
    public async Task CreateUser_WithAnEmailTooLongForItsKey_ReturnsInvalidEmail()
    {
        await using var scope = NewScope();
        var result = await Users(scope).CreateAsync(
            new TestUser { Email = new string('a', 600) + "@example.com", UserName = "x" });
        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.InvalidEmail));
    }

    [Fact]
    public async Task UpdateUser_ToAUserNameTooLongForItsKey_ReturnsInvalidUserName()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");

        await using var scope = NewScope();
        var users = Users(scope);
        var result = await users.SetUserNameAsync((await users.FindByIdAsync(userId))!, new string('a', 600));
        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.InvalidUserName));
        Assert.Equal("alice", (await LoadFresh(userId))!.UserName);
    }

    [Fact]
    public async Task CreateRole_WithANameTooLongForItsKey_ReturnsInvalidRoleName()
    {
        await using var scope = NewScope();
        var result = await Roles(scope).CreateAsync(new TestRole { Name = new string('r', 600) });
        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.InvalidRoleName));
    }

    [Fact]
    public async Task CreateUser_WithAPresetIdTooLongForItsStampKey_Throws()
    {
        await using var scope = NewScope();
        await Assert.ThrowsAsync<ArgumentException>(() => UserStore(scope).CreateAsync(
            new TestUser { Id = "TestUsers/" + new string('a', 600), Email = "x@example.com", UserName = "x" },
            CancellationToken.None));
        Assert.Equal(0, await UserDocumentCount());
    }

    // --- Roles without a name ---

    [Fact]
    public async Task RoleWithoutAName_DoesNotBreakSignIn()
    {
        await PutOutsideTheStoreAsync(new TestRole(), "TestRoles/nameless");
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await SetRolesOutsideTheStoreAsync(userId, "TestRoles/nameless");

        await using var scope = NewScope();
        var user = (await Users(scope).FindByIdAsync(userId))!;
        Assert.Empty(await Users(scope).GetRolesAsync(user));
        await scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>().CreateAsync(user);
    }

    // --- Conflicts report their real cause ---

    [Fact]
    public async Task CreatesRacingOnAPresetIdAndEmail_LoserGetsDuplicateUserId()
    {
        IdentityResult result;
        await using (var scope = NewScope())
        using (Race(a => UrlHas(a, "bulk_docs"), async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Users(other).CreateAsync(
                       new TestUser { Id = "TestUsers/alice", Email = "alice@example.com", UserName = "alice" }));
               }))
        {
            result = await Users(scope).CreateAsync(
                new TestUser { Id = "TestUsers/alice", Email = "alice@example.com", UserName = "alice" });
        }

        var error = Assert.Single(result.Errors);
        Assert.Equal(RavenUserStore<TestUser>.DuplicateUserIdCode, error.Code);
    }

    [Fact]
    public async Task CreatesRacingOnAPresetIdAndName_LoserGetsDuplicateRoleId()
    {
        IdentityResult result;
        await using (var scope = NewScope())
        using (Race(a => UrlHas(a, "bulk_docs"), async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Roles(other).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" }));
               }))
        {
            result = await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" });
        }

        var error = Assert.Single(result.Errors);
        Assert.Equal(RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode, error.Code);
    }

    [Fact]
    public async Task StoreDuplicateUserName_ShowsTheNameAsEntered()
    {
        await CreateUserAsync("alice@example.com", userName: "alice");

        await using var scope = NewScope();
        // The store directly: UserValidator catches this first when going through UserManager.
        var result = await UserStore(scope).CreateAsync(
            new TestUser { Email = "other@example.com", UserName = "Alice" }, CancellationToken.None);
        var error = Assert.Single(result.Errors);
        Assert.Equal(nameof(IdentityErrorDescriber.DuplicateUserName), error.Code);
        Assert.Contains("'Alice'", error.Description);
    }

    // --- Collection names in the role cleanup query ---

    [Fact]
    public async Task DeleteRole_WithAUsersCollectionNameEndingInABackslash_RemovesItFromUsers()
    {
        using var store = new DocumentStore { Urls = Store.Urls, Database = Store.Database };
        var defaultName = store.Conventions.FindCollectionName;
        store.Conventions.FindCollectionName = t => t == typeof(TestUser) ? @"Odd\" : defaultName(t);
        store.Initialize();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IDocumentStore>(store);
        services.AddScoped(sp => sp.GetRequiredService<IDocumentStore>().OpenAsyncSession());
        services.AddIdentityCore<TestUser>().AddRoles<TestRole>().AddRavenDbIdentityStores<TestUser, TestRole>();
        await using var provider = services.BuildServiceProvider();

        string userId;
        await using (var scope = provider.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
            var roles = scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();
            var user = new TestUser { Email = "alice@example.com", UserName = "alice" };
            AssertSucceeded(await users.CreateAsync(user));
            userId = user.Id!;
            AssertSucceeded(await roles.CreateAsync(new TestRole { Name = "Admin" }));
            AssertSucceeded(await users.AddToRoleAsync(user, "Admin"));
            AssertSucceeded(await roles.DeleteAsync((await roles.FindByNameAsync("Admin"))!));
        }

        using var session = store.OpenAsyncSession();
        Assert.Empty((await session.LoadAsync<TestUser>(userId))!.Roles);
    }
}
