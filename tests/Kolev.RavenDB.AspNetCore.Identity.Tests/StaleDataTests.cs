using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Kolev.RavenDB.AspNetCore.Identity.Extensions;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// Data written outside the store (stale reservations, roles without stamps, custom ID conventions), large users, and
/// edge-case lookups.
/// </summary>
public class StaleDataTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private async Task<string?> CompareExchangeValueOf(string key) =>
        (await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(key)))?.Value;

    private async Task DeleteOutsideTheStoreAsync(string id)
    {
        using var session = Store.OpenAsyncSession();
        session.Delete(id);
        await session.SaveChangesAsync();
    }

    private Task PatchOutsideTheStoreAsync(string id, string script) =>
        Store.Operations.SendAsync(new PatchOperation(id, null, new PatchRequest { Script = script }));

    private async Task<List<string>> CreateRolesAsync(int count)
    {
        var names = Enumerable.Range(1, count).Select(i => $"Role{i}").ToList();
        foreach (var name in names)
        {
            await using var scope = NewScope();
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Name = name }));
        }

        return names;
    }

    /// <summary>Adds <paramref name="count"/> logins a few at a time, so setup stays within the request limit.</summary>
    private async Task AddLoginsAsync(string userId, int count)
    {
        for (var start = 0; start < count; start += 5)
        {
            await using var scope = NewScope();
            var users = Users(scope);
            var user = (await users.FindByIdAsync(userId))!;
            for (var i = start; i < Math.Min(start + 5, count); i++)
            {
                AssertSucceeded(await users.AddLoginAsync(user, new UserLoginInfo("Provider", $"key-{i}", "Provider")));
            }
        }
    }

    // --- The session request limit (30 by default) ---

    [Fact]
    public async Task SignIn_OfAUserIn40Roles_IncludesEveryRole()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var names = await CreateRolesAsync(40);
        foreach (var batch in names.Chunk(10))
        {
            await using var scope = NewScope();
            var users = Users(scope);
            AssertSucceeded(await users.AddToRolesAsync((await users.FindByIdAsync(userId))!, batch));
        }

        await using (var scope = NewScope())
        {
            var user = (await Users(scope).FindByNameAsync("alice"))!;
            var principal = await scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>()
                .CreateAsync(user);
            Assert.Equal(names.Order(), principal.FindAll(ClaimTypes.Role).Select(c => c.Value).Order());
        }
    }

    [Fact]
    public async Task AddToRoles_With40RolesAtOnce_Succeeds()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var names = await CreateRolesAsync(40);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.AddToRolesAsync((await users.FindByIdAsync(userId))!, names));
        }

        Assert.Equal(40, (await LoadFresh(userId))!.Roles.Count);
    }

    [Fact]
    public async Task Delete_OfAUserWith40Logins_ReleasesThemAll()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await AddLoginsAsync(userId, 40);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.DeleteAsync((await users.FindByIdAsync(userId))!));
        }

        Assert.Null(await CompareExchangeValueOf(Conventions.LoginCompareExchangeKeyFor("Provider", "key-39")));
    }

    [Fact]
    public async Task Delete_OfAUserWith40LoginsRemovedOutsideTheStore_ReleasesThemAll()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await AddLoginsAsync(userId, 40);
        var lastCopy = (await LoadFresh(userId))!;
        await DeleteOutsideTheStoreAsync(userId);

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).DeleteAsync(lastCopy));
        }

        Assert.Null(await CompareExchangeValueOf(Conventions.LoginCompareExchangeKeyFor("Provider", "key-39")));
        Assert.Null(await ReservationFor("alice@example.com"));
    }

    [Fact]
    public async Task Update_RemovingMany40LoginsAtOnce_ReleasesThemAll()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await AddLoginsAsync(userId, 40);

        await using (var scope = NewScope())
        {
            var store = (IUserLoginStore<TestUser>)UserStore(scope);
            var user = (await store.FindByIdAsync(userId, CancellationToken.None))!;
            for (var i = 0; i < 40; i++)
            {
                await store.RemoveLoginAsync(user, "Provider", $"key-{i}", CancellationToken.None);
            }

            AssertSucceeded(await store.UpdateAsync(user, CancellationToken.None));
        }

        Assert.Null(await CompareExchangeValueOf(Conventions.LoginCompareExchangeKeyFor("Provider", "key-0")));
        Assert.Null(await CompareExchangeValueOf(Conventions.LoginCompareExchangeKeyFor("Provider", "key-39")));
    }

    // --- Roles renamed or saved outside the store ---

    [Fact]
    public async Task RoleRenamedOutsideTheStore_IsNotFoundByItsOldName()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var role = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(role));
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }

        await PatchOutsideTheStoreAsync(role.Id!, "this.Name = 'Guest'; this.NormalizedName = 'GUEST';");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = (await users.FindByIdAsync(userId))!;
            Assert.Null(await Roles(scope).FindByNameAsync("Admin"));
            Assert.False(await Roles(scope).RoleExistsAsync("Admin"));
            Assert.False(await users.IsInRoleAsync(user, "Admin"));
            Assert.Empty(await users.GetUsersInRoleAsync("Admin"));
            await Assert.ThrowsAsync<InvalidOperationException>(() => users.AddToRoleAsync(user, "Admin"));
        }

        // The stale reservation is taken over by a new role with the name.
        var admin = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(admin));
            Assert.Equal(admin.Id, (await Roles(scope).FindByNameAsync("Admin"))?.Id);
            var users = Users(scope);
            Assert.False(await users.IsInRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }
    }

    [Fact]
    public async Task RoleSavedOutsideTheStore_CanBeUpdatedAndGetsItsReservations()
    {
        using (var session = Store.OpenAsyncSession())
        {
            await session.StoreAsync(new TestRole { Name = "Admin", NormalizedName = "ADMIN" }, "TestRoles/seeded");
            await session.SaveChangesAsync();
        }

        await using (var scope = NewScope())
        {
            var role = (await Roles(scope).FindByIdAsync("TestRoles/seeded"))!;
            role.Description = "changed";
            AssertSucceeded(await Roles(scope).UpdateAsync(role));
        }

        Assert.Equal("TestRoles/seeded", await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("ADMIN")));
        Assert.NotNull(await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor("TestRoles/seeded")));

        await using (var scope = NewScope())
        {
            Assert.Equal("changed", (await Roles(scope).FindByNameAsync("ADMIN"))?.Description);
        }
    }

    [Fact]
    public async Task RoleSavedOutsideTheStore_CanBeDeleted()
    {
        using (var session = Store.OpenAsyncSession())
        {
            await session.StoreAsync(new TestRole { Name = "Admin", NormalizedName = "ADMIN" }, "TestRoles/seeded");
            await session.SaveChangesAsync();
        }

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByIdAsync("TestRoles/seeded"))!));
        }

        using (var session = Store.OpenAsyncSession())
        {
            Assert.Null(await session.LoadAsync<TestRole>("TestRoles/seeded"));
        }
    }

    [Fact]
    public async Task RoleSavedOutsideTheStore_StaleCopyStillFailsTheUpdate()
    {
        using (var session = Store.OpenAsyncSession())
        {
            await session.StoreAsync(new TestRole { Name = "Admin", NormalizedName = "ADMIN" }, "TestRoles/seeded");
            await session.SaveChangesAsync();
        }

        TestRole first, second;
        await using (var scope = NewScope())
        {
            first = (await Roles(scope).FindByIdAsync("TestRoles/seeded"))!;
        }

        await using (var scope = NewScope())
        {
            second = (await Roles(scope).FindByIdAsync("TestRoles/seeded"))!;
        }

        await using (var scope = NewScope())
        {
            first.Description = "first";
            AssertSucceeded(await Roles(scope).UpdateAsync(first));
        }

        await using (var scope = NewScope())
        {
            second.Description = "second";
            var result = await Roles(scope).UpdateAsync(second);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        }
    }

    // --- Stale user reservations are taken over ---

    [Fact]
    public async Task EmailChangedOutsideTheStore_CanBeTakenByAnotherUser()
    {
        var aliceId = await CreateUserAsync("alice@example.com", userName: "alice");
        await PatchOutsideTheStoreAsync(aliceId, "this.Email = 'alice@new.example.com';");

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).CreateAsync(new TestUser { Email = "alice@example.com", UserName = "other" }));
        }

        Assert.NotEqual(aliceId, await ReservationFor("alice@example.com"));
    }

    [Fact]
    public async Task LoginRemovedOutsideTheStore_CanBeAddedToAnotherUser()
    {
        var aliceId = await CreateUserAsync("alice@example.com", userName: "alice");
        await AddLoginsAsync(aliceId, 1);
        await PatchOutsideTheStoreAsync(aliceId, "this.Logins = [];");
        var bobId = await CreateUserAsync("bob@example.com", userName: "bob");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.AddLoginAsync((await users.FindByIdAsync(bobId))!,
                new UserLoginInfo("Provider", "key-0", "Provider")));
        }

        Assert.Equal(bobId, await CompareExchangeValueOf(Conventions.LoginCompareExchangeKeyFor("Provider", "key-0")));
    }

    // --- IDs from a custom convention ---

    private IDocumentStore StoreWithDisplayNameIds()
    {
        var store = new DocumentStore { Urls = Store.Urls, Database = Store.Database };
        store.Conventions.AsyncDocumentIdGenerator = (_, entity) => Task.FromResult(entity switch
        {
            TestUser u => $"TestUsers/{u.DisplayName}",
            TestRole r => $"TestRoles/{r.Description}",
            _ => throw new InvalidOperationException()
        });
        return store.Initialize();
    }

    private static ServiceProvider ServicesFor(IDocumentStore store)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(store);
        services.AddScoped(sp => sp.GetRequiredService<IDocumentStore>().OpenAsyncSession());
        services.AddIdentityCore<TestUser>(o => o.User.RequireUniqueEmail = true)
            .AddRoles<TestRole>()
            .AddRavenDbIdentityStores<TestUser, TestRole>();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task ConventionId_OfAnExistingDocument_ReturnsDuplicateUserIdAndLeavesItAlone()
    {
        using var store = StoreWithDisplayNameIds();
        using (var session = store.OpenAsyncSession())
        {
            await session.StoreAsync(new TestUser { Email = "legacy@example.com", UserName = "legacy", DisplayName = "x" },
                "TestUsers/x");
            await session.SaveChangesAsync();
        }

        await using var services = ServicesFor(store);
        await using (var scope = services.CreateAsyncScope())
        {
            var result = await scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>()
                .CreateAsync(new TestUser { Email = "new@example.com", UserName = "new", DisplayName = "x" });
            Assert.Contains(result.Errors, e => e.Code == RavenUserStore<TestUser>.DuplicateUserIdCode);
        }

        Assert.Equal("legacy", (await LoadFresh("TestUsers/x"))!.UserName);
        Assert.Null(await ReservationFor("new@example.com"));
    }

    [Fact]
    public async Task ConventionId_OfAUserRemovedOutsideTheStore_PointsToTheCleanup()
    {
        using var store = StoreWithDisplayNameIds();
        await using var services = ServicesFor(store);
        await using (var scope = services.CreateAsyncScope())
        {
            AssertSucceeded(await scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>()
                .CreateAsync(new TestUser { Email = "bob@example.com", UserName = "bob", DisplayName = "x" }));
        }

        await DeleteOutsideTheStoreAsync("TestUsers/x");

        await using (var scope = services.CreateAsyncScope())
        {
            var result = await scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>()
                .CreateAsync(new TestUser { Email = "carol@example.com", UserName = "carol", DisplayName = "x" });
            var error = Assert.Single(result.Errors);
            Assert.Equal(RavenUserStore<TestUser>.DuplicateUserIdCode, error.Code);
            Assert.Contains(nameof(RavenUserStore<TestUser>.ReleaseReservationsOfRemovedUserAsync), error.Description);
        }
    }

    [Fact]
    public async Task ConventionId_OfAnExistingRoleDocument_ReturnsDuplicateRoleIdAndLeavesItAlone()
    {
        using var store = StoreWithDisplayNameIds();
        using (var session = store.OpenAsyncSession())
        {
            await session.StoreAsync(new TestRole { Name = "Legacy", NormalizedName = "LEGACY", Description = "x" },
                "TestRoles/x");
            await session.SaveChangesAsync();
        }

        await using var services = ServicesFor(store);
        await using (var scope = services.CreateAsyncScope())
        {
            var result = await scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>()
                .CreateAsync(new TestRole { Name = "New", Description = "x" });
            Assert.Contains(result.Errors, e => e.Code == RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode);
        }

        using (var session = Store.OpenAsyncSession())
        {
            Assert.Equal("Legacy", (await session.LoadAsync<TestRole>("TestRoles/x"))!.Name);
        }
    }

    [Fact]
    public async Task ConventionId_OfADeletedRole_SaysTheConventionCantReuseIt()
    {
        using var store = StoreWithDisplayNameIds();
        await using var services = ServicesFor(store);
        await using (var scope = services.CreateAsyncScope())
        {
            var roles = scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();
            var role = new TestRole { Name = "Admin", Description = "x" };
            Assert.True((await roles.CreateAsync(role)).Succeeded);
            Assert.True((await roles.DeleteAsync(role)).Succeeded);
        }

        await using (var scope = services.CreateAsyncScope())
        {
            var result = await scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>()
                .CreateAsync(new TestRole { Name = "Admin", Description = "x" });
            var error = Assert.Single(result.Errors);
            Assert.Equal(RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode, error.Code);
            Assert.Contains("ID convention", error.Description);
        }
    }

    // --- Owner IDs ignore case ---

    [Fact]
    public async Task DeleteAsync_WithACopyWhoseIdDiffersInCase_ReleasesTheReservations()
    {
        var id = await CreateUserAsync("alice@example.com", userName: "alice");
        var copy = (await LoadFresh(id))!;
        await DeleteOutsideTheStoreAsync(id);
        copy.Id = id.ToLowerInvariant();
        Assert.NotEqual(id, copy.Id);

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).DeleteAsync(copy));
        }

        Assert.Null(await ReservationFor("alice@example.com"));
        Assert.Null(await UserNameReservationFor("alice"));
    }

    // --- Empty lookups ---

    [Fact]
    public async Task Lookups_WithAnEmptyNameOrId_ReturnNothing()
    {
        await using var scope = NewScope();
        Assert.False(await Roles(scope).RoleExistsAsync(""));
        Assert.Null(await Roles(scope).FindByNameAsync(" "));
        Assert.Null(await Roles(scope).FindByIdAsync(" "));
        Assert.Null(await Users(scope).FindByIdAsync(""));
        Assert.Null(await UserStore(scope).FindByIdAsync(" ", CancellationToken.None));
    }

    [Fact]
    public async Task Lookups_WithANullNameOrId_Throw()
    {
        await using var scope = NewScope();
        var roles = scope.ServiceProvider.GetRequiredService<IRoleStore<TestRole>>();
        await Assert.ThrowsAsync<ArgumentNullException>(() => roles.FindByIdAsync(null!, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentNullException>(() => roles.FindByNameAsync(null!, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentNullException>(() => UserStore(scope).FindByIdAsync(null!, CancellationToken.None));
    }
}
