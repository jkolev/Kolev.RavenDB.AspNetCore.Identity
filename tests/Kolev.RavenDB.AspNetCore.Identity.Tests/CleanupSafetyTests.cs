using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// Releasing what removed users and roles left behind must never release values of a user or role that exists, and
/// role membership cleanup must not strip or grant the wrong role.
/// </summary>
public class CleanupSafetyTests : IdentityTestBase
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

    private async Task DeleteOutsideTheStoreAsync(string id)
    {
        using var session = Store.OpenAsyncSession();
        session.Delete(id);
        await session.SaveChangesAsync();
    }

    private async Task PutOutsideTheStoreAsync(object document, string id)
    {
        using var session = Store.OpenAsyncSession();
        await session.StoreAsync(document, id);
        await session.SaveChangesAsync();
    }

    private Task SetRolesOutsideTheStoreAsync(string userId, params string[] roles) =>
        Store.Operations.SendAsync(new PatchOperation(userId, null,
            new PatchRequest { Script = "this.Roles = args.roles;", Values = { ["roles"] = roles } }));

    private async Task<List<string>> RolesOf(string userId) => (await LoadFresh(userId))!.Roles.ToList();

    /// <summary>
    /// Runs <paramref name="race"/> once, right after the first request whose URL contains
    /// <paramref name="trigger"/> (and, if given, the HTTP method) completes, before the store sends its next request.
    /// </summary>
    private IDisposable RaceAfter(string trigger, Func<Task> race, HttpMethod? method = null)
    {
        var executor = Store.GetRequestExecutor();
        var triggered = false;
        var raced = false;

        void OnBefore(object? sender, BeforeRequestEventArgs args)
        {
            if (raced)
            {
                return;
            }

            if (triggered)
            {
                raced = true;
                race().GetAwaiter().GetResult();
                return;
            }

            if (Uri.UnescapeDataString(args.Url).Contains(trigger, StringComparison.OrdinalIgnoreCase) &&
                (method == null || args.Request.Method == method))
            {
                triggered = true;
            }
        }

        executor.OnBeforeRequest += OnBefore;
        return new Unsubscribe(() => executor.OnBeforeRequest -= OnBefore);
    }

    private sealed class Unsubscribe(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    // --- The document only looks missing ---

    [Fact]
    public async Task UserDeleteAsync_WhenTheDocumentExistsAgainAfterTheMiss_ReleasesNothing()
    {
        var id = await CreateUserAsync("alice@example.com", userName: "alice");
        var original = (await LoadFresh(id))!;
        await DeleteOutsideTheStoreAsync(id);

        // The document is back (restored, or created moments ago and not yet visible) once the store has seen it
        // missing.
        IdentityResult result;
        await using (var scope = NewScope())
        using (RaceAfter(id, () => PutOutsideTheStoreAsync(original, id)))
        {
            result = await UserStore(scope).DeleteAsync(original, CancellationToken.None);
        }

        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        Assert.Equal(id, await ReservationFor("alice@example.com"));
        Assert.Equal(id, await UserNameReservationFor("alice"));
        Assert.NotNull(await CompareExchangeValueOf(Conventions.ConcurrencyStampCompareExchangeKeyFor(id)));
    }

    [Fact]
    public async Task RoleDeleteAsync_WhenTheDocumentExistsAgainAfterTheMiss_ReleasesNothingAndKeepsMembers()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var role = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(role));
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }

        var original = (await LoadFreshRole(role.Id!))!;
        await DeleteOutsideTheStoreAsync(role.Id!);

        IdentityResult result;
        await using (var scope = NewScope())
        using (RaceAfter(role.Id!, () => PutOutsideTheStoreAsync(original, role.Id!)))
        {
            result = await Roles(scope).DeleteAsync(original);
        }

        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        Assert.Equal(role.Id, await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("ADMIN")));
        Assert.Equal([role.Id!], await RolesOf(userId));
    }

    [Fact]
    public async Task RoleDeleteAsync_WhenItsLeftoversChangeWhileReleasing_ReturnsConcurrencyFailureAndKeepsMembers()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var role = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(role));
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }

        var stampKey = Conventions.RoleConcurrencyStampCompareExchangeKeyFor(role.Id!);
        await DeleteOutsideTheStoreAsync(role.Id!);

        // Right after the store reads the stamp value, a new role with this ID takes it over.
        IdentityResult result;
        await using (var scope = NewScope())
        using (RaceAfter(stampKey, async () =>
               {
                   var stamp = await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(stampKey));
                   await Store.Operations.SendAsync(
                       new PutCompareExchangeValueOperation<string>(stampKey, "new-role", stamp.Index));
               }, HttpMethod.Get))
        {
            result = await Roles(scope).DeleteAsync(role);
        }

        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        Assert.Equal([role.Id!], await RolesOf(userId));
    }

    [Fact]
    public async Task Barrier_LeavesNoValuesBehind()
    {
        var id = await CreateUserAsync("alice@example.com", userName: "alice");
        await DeleteOutsideTheStoreAsync(id);

        await using (var scope = NewScope())
        {
            var store = (RavenUserStore<TestUser>)UserStore(scope);
            Assert.True(await store.ReleaseReservationsOfRemovedUserAsync(id) > 0);
        }

        var left = await Store.Operations.SendAsync(
            new GetCompareExchangeValuesOperation<string>("identity-barriers/", 0, 10));
        Assert.Empty(left);
    }

    // --- Role membership cleanup ---

    [Fact]
    public async Task DeleteRole_RemovesItsIdFromUsersWhoListItInAnotherCase()
    {
        var role = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(role));
        }

        // Document IDs ignore case, so a user saved outside the store may list the ID in another case.
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await SetRolesOutsideTheStoreAsync(userId, role.Id!.ToUpperInvariant());

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByIdAsync(role.Id!))!));
        }

        Assert.Empty(await RolesOf(userId));
    }

    [Fact]
    public async Task CreateRole_WithAPresetIdThatUsersStillList_RemovesItFromThemFirst()
    {
        // Left by a deleted role whose membership cleanup failed.
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await SetRolesOutsideTheStoreAsync(userId, "TestRoles/admin");

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" }));
            var users = Users(scope);
            Assert.False(await users.IsInRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }

        Assert.Empty(await RolesOf(userId));
    }

    [Fact]
    public async Task CreateRole_WithAPresetId_WhenRemovingItFromUsersFails_DoesNotCreateTheRole()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await SetRolesOutsideTheStoreAsync(userId, "TestRoles/admin");

        IdentityResult result;
        var executor = Store.GetRequestExecutor();
        // The cleanup finds the users with a query, after the create reserves the ID (its first save). RoleValidator's
        // lookup may query before that.
        var reserved = false;
        void FailPatches(object? sender, BeforeRequestEventArgs args)
        {
            if (args.Url.Contains("/bulk_docs", StringComparison.OrdinalIgnoreCase))
            {
                reserved = true;
            }
            else if (reserved && args.Url.Contains("/queries", StringComparison.OrdinalIgnoreCase))
            {
                throw new HttpRequestException("Simulated failure");
            }
        }

        executor.OnBeforeRequest += FailPatches;
        try
        {
            await using var scope = NewScope();
            result = await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" });
        }
        finally
        {
            executor.OnBeforeRequest -= FailPatches;
        }

        Assert.Contains(result.Errors, e => e.Code == RavenRoleStore<TestRole, TestUser>.RoleIdStillAssignedCode);
        Assert.Null(await LoadFreshRole("TestRoles/admin"));
        // The ID's reservation is released, so a later attempt can succeed.
        Assert.Null(await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor("TestRoles/admin")));
        Assert.Null(await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("ADMIN")));
    }

    // --- Reservations kept in step ---

    [Fact]
    public async Task Update_BackfillsAMissingEmailReservation()
    {
        // Saved outside the store, so it has no reservations.
        var user = new TestUser { Email = "legacy@example.com", UserName = "legacy" };
        await PutOutsideTheStoreAsync(user, "TestUsers/legacy");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var loaded = (await store.FindByIdAsync("TestUsers/legacy", CancellationToken.None))!;
            loaded.DisplayName = "Legacy";
            AssertSucceeded(await store.UpdateAsync(loaded, CancellationToken.None));
        }

        Assert.Equal("TestUsers/legacy", await ReservationFor("legacy@example.com"));

        // The reservation now keeps the address unique.
        await using (var scope = NewScope())
        {
            var result = await Users(scope).CreateAsync(new TestUser { Email = "legacy@example.com", UserName = "other" });
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateEmail));
        }
    }

    [Fact]
    public async Task Update_OfALegacyDuplicateEmail_StillSucceeds()
    {
        var ownerId = await CreateUserAsync("shared@example.com", userName: "owner");
        var duplicate = new TestUser { Email = "shared@example.com", UserName = "duplicate" };
        await PutOutsideTheStoreAsync(duplicate, "TestUsers/duplicate");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var loaded = (await store.FindByIdAsync("TestUsers/duplicate", CancellationToken.None))!;
            loaded.DisplayName = "Duplicate";
            AssertSucceeded(await store.UpdateAsync(loaded, CancellationToken.None));
        }

        Assert.Equal(ownerId, await ReservationFor("shared@example.com"));
    }

    [Fact]
    public async Task Update_WithAUserNameThatDiffersOnlyInCaseFolding_KeepsItsReservation()
    {
        // The Kelvin sign lowercases to 'k', so both names have the same reservation key, but OrdinalIgnoreCase
        // treats them as different names.
        var id = await CreateUserAsync("kelvin@example.com", userName: "kelvin");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var user = (await store.FindByIdAsync(id, CancellationToken.None))!;
            user.UserName = "\u212Aelvin";
            AssertSucceeded(await store.UpdateAsync(user, CancellationToken.None));
        }

        Assert.Equal(id, await UserNameReservationFor("kelvin"));
    }

    // --- Errors ---

    [Fact]
    public async Task CreateUser_WithThePresetIdOfAUserRemovedOutsideTheStore_PointsToTheCleanup()
    {
        var id = await CreateUserAsync("alice@example.com", userName: "alice");
        await DeleteOutsideTheStoreAsync(id);

        await using var scope = NewScope();
        var result = await Users(scope).CreateAsync(new TestUser { Id = id, Email = "bob@example.com", UserName = "bob" });

        var error = Assert.Single(result.Errors);
        Assert.Equal(RavenUserStore<TestUser>.DuplicateUserIdCode, error.Code);
        Assert.Contains(nameof(RavenUserStore<TestUser>.ReleaseReservationsOfRemovedUserAsync), error.Description);
    }

    [Fact]
    public async Task CreateRole_WithThePresetIdOfARoleRemovedOutsideTheStore_PointsToTheCleanup()
    {
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" }));
        }

        await DeleteOutsideTheStoreAsync("TestRoles/admin");

        await using (var scope = NewScope())
        {
            var result = await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Other" });

            var error = Assert.Single(result.Errors);
            Assert.Equal(RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode, error.Code);
            Assert.Contains(nameof(RavenRoleStore<TestRole, TestUser>.ReleaseReservationsOfRemovedRoleAsync),
                error.Description);
        }
    }

    [Fact]
    public async Task CreateUser_WithThePresetIdOfAnExistingUser_KeepsThePlainError()
    {
        var id = await CreateUserAsync("alice@example.com", userName: "alice");

        await using var scope = NewScope();
        var result = await Users(scope).CreateAsync(new TestUser { Id = id, Email = "bob@example.com", UserName = "bob" });

        var error = Assert.Single(result.Errors);
        Assert.Equal(RavenUserStore<TestUser>.DuplicateUserIdCode, error.Code);
        Assert.DoesNotContain("removed outside the store", error.Description);
    }

    // --- Extensibility ---

    [Theory]
    [InlineData(nameof(RavenUserStore<TestUser>.SetLockoutEnabledAsync))]
    [InlineData(nameof(RavenUserStore<TestUser>.GetSecurityStampAsync))]
    public void UserStoreAccessor_CanBeOverridden(string method)
    {
        var info = typeof(RavenUserStore<TestUser>).GetMethod(method)!;
        Assert.True(info.IsVirtual && !info.IsFinal);
    }

    private async Task<TestRole?> LoadFreshRole(string id)
    {
        using var session = Store.OpenAsyncSession();
        return await session.LoadAsync<TestRole>(id);
    }
}
