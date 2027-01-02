using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Extensions;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// A role ID must never be granted by accident (through a concurrent create or a stale user save), and data saved
/// outside the store (roles without reservations, users and roles without stamp values, malformed entries) must keep
/// working.
/// </summary>
public class RoleIdAndLegacyDataTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private Task PatchOutsideTheStoreAsync(string id, string script) =>
        Store.Operations.SendAsync(new PatchOperation(id, null, new PatchRequest { Script = script }));

    private async Task<CompareExchangeValue<string>?> CompareExchangeValueOf(string key) =>
        await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(key));

    private async Task DeleteCompareExchangeValueAsync(string key)
    {
        var value = await CompareExchangeValueOf(key);
        await Store.Operations.SendAsync(new DeleteCompareExchangeValueOperation<string>(key, value!.Index));
    }

    private async Task SeedRoleAsync(string id, string name)
    {
        using var session = Store.OpenAsyncSession();
        await session.StoreAsync(new TestRole { Name = name, NormalizedName = name.ToUpperInvariant() }, id);
        await session.SaveChangesAsync();
    }

    private async Task<TestRole?> LoadFreshRole(string id)
    {
        using var session = Store.OpenAsyncSession();
        return await session.LoadAsync<TestRole>(id);
    }

    /// <summary>
    /// Runs <paramref name="race"/> once from the request hook: in the first request matching
    /// <paramref name="match"/>, before it is sent, or in the request after it if <paramref name="after"/>.
    /// </summary>
    private IDisposable Race(Func<BeforeRequestEventArgs, bool> match, Func<Task> race, bool after)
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

            if (triggered || (!after && match(args)))
            {
                raced = true;
                race().GetAwaiter().GetResult();
                return;
            }

            if (match(args))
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

    private static bool UrlHas(BeforeRequestEventArgs args, string text) =>
        Uri.UnescapeDataString(args.Url).Contains(text, StringComparison.OrdinalIgnoreCase);

    // --- Preset role IDs ---

    [Fact]
    public async Task PresetIdCreate_RacingAnotherCreateWithThatId_DoesNotStripItsMembers()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");

        IdentityResult second;
        var nameReads = 0;
        await using (var scope = NewScope())
        // RoleValidator reads the name first; the store's own check is the second read. The other create commits
        // the role, and a member joins, right after that check.
        using (Race(a => UrlHas(a, "cmpxchg") && UrlHas(a, "roles/admins") && ++nameReads == 2, async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Roles(other).CreateAsync(new TestRole { Id = "TestRoles/boss", Name = "Admins" }));
                   var users = Users(other);
                   AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admins"));
               }, after: true))
        {
            second = await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/boss", Name = "Admins" });
        }

        Assert.Contains(second.Errors, e => e.Code == RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode);
        Assert.Equal(["TestRoles/boss"], (await LoadFresh(userId))!.Roles);
        // The winning role's stamp value is intact.
        Assert.Equal((await LoadFreshRole("TestRoles/boss"))!.ConcurrencyStamp,
            (await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor("TestRoles/boss")))!.Value);
    }

    [Fact]
    public async Task PresetIdCreate_LosingOnTheName_ReleasesItsReservationOfTheId()
    {
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Name = "Admins" }));
        }

        // The name check passes (RoleValidator and the store both read it before this role exists)...
        var nameReads = 0;
        await using (var scope = NewScope())
        using (Race(a => UrlHas(a, "cmpxchg") && UrlHas(a, "roles/editors") && ++nameReads == 2, async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Roles(other).CreateAsync(new TestRole { Name = "Editors" }));
               }, after: true))
        {
            // ...but another role takes the name before the save.
            var result = await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/editors", Name = "Editors" });
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateRoleName));
        }

        Assert.Null(await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor("TestRoles/editors")));
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/editors", Name = "Other" }));
        }
    }

    [Fact]
    public async Task PresetIdCreate_WhileAnotherCreateHoldsTheId_SaysSo()
    {
        // A create that reserved the ID and hasn't finished, or was interrupted.
        await Store.Operations.SendAsync(new PutCompareExchangeValueOperation<string>(
            Conventions.RoleConcurrencyStampCompareExchangeKeyFor("TestRoles/admin"), "pending:abc", 0));

        await using var scope = NewScope();
        var result = await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Admin" });

        var error = Assert.Single(result.Errors);
        Assert.Equal(RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode, error.Code);
        Assert.Contains("in progress", error.Description);
    }

    // --- Membership cleanup and stale user copies ---

    [Fact]
    public async Task StaleUserSave_AfterTheRoleIsDeletedAndRecreatedWithItsId_FailsAndGrantsNothing()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/ops", Name = "Ops" }));
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Ops"));
        }

        // A long-running job holds a copy of the user across the delete and the new create.
        await using var job = NewScope();
        var staleCopy = (await Users(job).FindByIdAsync(userId))!;

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByIdAsync("TestRoles/ops"))!));
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/ops", Name = "Ops" }));
        }

        var saved = await Users(job).SetPhoneNumberAsync(staleCopy, "555-0100");
        Assert.Contains(saved.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.False(await users.IsInRoleAsync((await users.FindByIdAsync(userId))!, "Ops"));
        }
    }

    [Fact]
    public async Task DeleteRole_RemovesItFromAUserWithoutAStampValue_AndGivesThemOne()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Name = "Ops" }));
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Ops"));
        }

        var stampKey = Conventions.ConcurrencyStampCompareExchangeKeyFor(userId);
        await DeleteCompareExchangeValueAsync(stampKey);

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByNameAsync("Ops"))!));
        }

        var user = (await LoadFresh(userId))!;
        Assert.Empty(user.Roles);
        Assert.Equal(user.ConcurrencyStamp, (await CompareExchangeValueOf(stampKey))!.Value);
    }

    // --- Roles saved outside the store ---

    [Fact]
    public async Task RoleSavedOutsideTheStore_IsFoundByNameAndCanBeJoined()
    {
        await SeedRoleAsync("TestRoles/seeded", "Admin");
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");

        await using (var scope = NewScope())
        {
            Assert.True(await Roles(scope).RoleExistsAsync("Admin"));
            Assert.Equal("TestRoles/seeded", (await Roles(scope).FindByNameAsync("Admin"))?.Id);

            var users = Users(scope);
            var user = (await users.FindByIdAsync(userId))!;
            AssertSucceeded(await users.AddToRoleAsync(user, "Admin"));
            Assert.True(await users.IsInRoleAsync(user, "Admin"));
        }

        Assert.Equal(["TestRoles/seeded"], (await LoadFresh(userId))!.Roles);
    }

    [Fact]
    public async Task RoleSavedOutsideTheStore_BlocksASecondRoleWithItsName()
    {
        await SeedRoleAsync("TestRoles/seeded", "Admin");

        await using var scope = NewScope();
        var result = await Roles(scope).CreateAsync(new TestRole { Name = "Admin" });

        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateRoleName));
    }

    [Fact]
    public async Task RoleWithNullClaims_DoesNotBreakSignInOrAddingAClaim()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var role = new TestRole { Name = "Admin" };
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(role));
            var users = Users(scope);
            AssertSucceeded(await users.AddToRoleAsync((await users.FindByIdAsync(userId))!, "Admin"));
        }

        await PatchOutsideTheStoreAsync(role.Id!, "this.Claims = null;");

        await using (var scope = NewScope())
        {
            var user = (await Users(scope).FindByIdAsync(userId))!;
            var principal = await scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>()
                .CreateAsync(user);
            Assert.Contains(principal.FindAll(ClaimTypes.Role), c => c.Value == "Admin");

            var loaded = (await Roles(scope).FindByNameAsync("Admin"))!;
            AssertSucceeded(await Roles(scope).AddClaimAsync(loaded, new Claim("permission", "read")));
        }
    }

    // --- Users and roles without stamp values ---

    [Fact]
    public async Task DeleteAndUpdate_OfAUserWithoutAStampValue_DoNotBringItBack()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        // As saved before stamp values existed.
        await DeleteCompareExchangeValueAsync(Conventions.ConcurrencyStampCompareExchangeKeyFor(userId));

        await using var updater = NewScope();
        var forUpdate = (await Users(updater).FindByIdAsync(userId))!;
        TestUser forDelete;
        await using (var scope = NewScope())
        {
            forDelete = (await Users(scope).FindByIdAsync(userId))!;
        }

        // The delete commits just before the update's save is sent.
        IdentityResult? deleted = null;
        IdentityResult updated;
        using (Race(a => UrlHas(a, "bulk_docs"), async () =>
               {
                   await using var scope = NewScope();
                   deleted = await Users(scope).DeleteAsync(forDelete);
               }, after: false))
        {
            updated = await Users(updater).SetPhoneNumberAsync(forUpdate, "555-0100");
        }

        AssertSucceeded(deleted!);
        Assert.Contains(updated.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        Assert.Null(await LoadFresh(userId));
        // Left so that no late update can create the value and write the user back.
        Assert.Equal("deleted",
            (await CompareExchangeValueOf(Conventions.ConcurrencyStampCompareExchangeKeyFor(userId)))!.Value);
    }

    [Fact]
    public async Task Delete_OfAUserWithNoStampAtAll_Succeeds()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await DeleteCompareExchangeValueAsync(Conventions.ConcurrencyStampCompareExchangeKeyFor(userId));
        await PatchOutsideTheStoreAsync(userId, "this.ConcurrencyStamp = null;");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.DeleteAsync((await users.FindByIdAsync(userId))!));
        }

        Assert.Null(await LoadFresh(userId));
        Assert.Null(await ReservationFor("alice@example.com"));

        // A new user can take the ID over.
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).CreateAsync(new TestUser { Id = userId, Email = "bob@example.com", UserName = "bob" }));
        }
    }

    [Fact]
    public async Task DeleteAndUpdate_OfARoleWithoutAStampValue_DoNotBringItBack()
    {
        await SeedRoleAsync("TestRoles/seeded", "Admin");

        TestRole forUpdate, forDelete;
        await using (var scope = NewScope())
        {
            forUpdate = (await Roles(scope).FindByIdAsync("TestRoles/seeded"))!;
            forDelete = (await Roles(scope).FindByIdAsync("TestRoles/seeded"))!;
        }

        IdentityResult? deleted = null;
        IdentityResult updated;
        await using (var scope = NewScope())
        using (Race(a => UrlHas(a, "bulk_docs"), async () =>
               {
                   await using var other = NewScope();
                   deleted = await Roles(other).DeleteAsync(forDelete);
               }, after: false))
        {
            forUpdate.Description = "changed";
            updated = await Roles(scope).UpdateAsync(forUpdate);
        }

        AssertSucceeded(deleted!);
        Assert.Contains(updated.Errors, e => e.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure));
        Assert.Null(await LoadFreshRole("TestRoles/seeded"));
    }

    [Fact]
    public async Task RoleWithoutAStampValue_OnceDeleted_LetsANewRoleTakeItsId()
    {
        await SeedRoleAsync("TestRoles/seeded", "Admin");

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).DeleteAsync((await Roles(scope).FindByIdAsync("TestRoles/seeded"))!));
        }

        Assert.Equal("deleted",
            (await CompareExchangeValueOf(Conventions.RoleConcurrencyStampCompareExchangeKeyFor("TestRoles/seeded")))!.Value);

        await using (var scope = NewScope())
        {
            AssertSucceeded(await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/seeded", Name = "Admin" }));
            Assert.Equal("TestRoles/seeded", (await Roles(scope).FindByNameAsync("Admin"))?.Id);
        }
    }

    // --- Malformed entries ---

    [Fact]
    public async Task UserWithALoginMissingItsProvider_CanStillBeUpdatedAndDeleted()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await PatchOutsideTheStoreAsync(userId,
            "this.Logins = [{ LoginProvider: null, ProviderKey: 'x', ProviderDisplayName: null }];");

        await using var scope = NewScope();
        var users = Users(scope);
        var user = (await users.FindByIdAsync(userId))!;
        AssertSucceeded(await users.SetPhoneNumberAsync(user, "555-0100"));
        AssertSucceeded(await users.DeleteAsync(user));
    }

    [Fact]
    public async Task UserWithAPasskeyMissingItsCredentialId_CanStillBeUpdatedAndDeleted()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await PatchOutsideTheStoreAsync(userId, "this.Passkeys = [{ CredentialId: null }];");

        await using var scope = NewScope();
        var users = Users(scope);
        var user = (await users.FindByIdAsync(userId))!;
        AssertSucceeded(await users.SetPhoneNumberAsync(user, "555-0100"));
        AssertSucceeded(await users.DeleteAsync(user));
    }

    // --- Options ---

    [Fact]
    public void ConfiguredOptions_AreAllKept()
    {
        var services = new ServiceCollection();
        services.AddLogging();
#pragma warning disable CS0618 // Obsolete options that still bind.
        services.AddIdentityCore<TestUser>().AddRoles<TestRole>()
            .AddRavenDbIdentityStores<TestUser, TestRole>(o =>
            {
                o.AutoSaveChanges = true;
                o.UseStaticIndexes = true;
            });
        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<RavenDbIdentityOptions>>().Value;
        Assert.True(options.AutoSaveChanges);
        Assert.True(options.UseStaticIndexes);
#pragma warning restore CS0618
    }
}
