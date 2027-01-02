using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Extensions;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Models;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class OrderWithCustomer
{
    public string? Id { get; set; }
    public string? CustomerId { get; set; }
}

public class AdminUser : TestUser;

public class AdminRole : TestRole;

public class Employee : RavenIdentityUser;

public class Department : RavenIdentityRole;

/// <summary>
/// Users held as includes are found, instances of another collection are refused, null list entries are ignored,
/// other user and role types in the database keep their reservations, and failed deletes stop tracking.
/// </summary>
public class IncludesSubclassesAndNullEntriesTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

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

    private Task PatchOutsideTheStoreAsync(string id, string script) =>
        Store.Operations.SendAsync(new PatchOperation(id, null, new PatchRequest { Script = script }));

    private async Task<string?> CompareExchangeValueOf(string key) =>
        (await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(key)))?.Value;

    private async Task<string> CreateRoleAsync(string name)
    {
        await using var scope = NewScope();
        var role = new TestRole { Name = name };
        AssertSucceeded(await Roles(scope).CreateAsync(role));
        return role.Id!;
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

    /// <summary>Fails the next save once its response arrives, as a dropped connection after a commit would.</summary>
    private IDisposable FailNextSaveAfterCommit()
    {
        var executor = Store.GetRequestExecutor();
        var fail = true;

        void OnSucceed(object? sender, SucceedRequestEventArgs args)
        {
            if (fail && args.Url.Contains("/bulk_docs", StringComparison.OrdinalIgnoreCase))
            {
                fail = false;
                throw new HttpRequestException("Simulated failure after commit");
            }
        }

        executor.OnSucceedRequest += OnSucceed;
        return new Unsubscribe(() => executor.OnSucceedRequest -= OnSucceed);
    }

    private sealed class Unsubscribe(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    /// <summary>A second app sharing the database, with its own user and role types.</summary>
    private ServiceProvider OtherAppServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(Store);
        services.AddScoped(sp => sp.GetRequiredService<IDocumentStore>().OpenAsyncSession(Store.Database));
        services.AddIdentityCore<Employee>(o => o.User.RequireUniqueEmail = true)
            .AddRoles<Department>()
            .AddRavenDbIdentityStores<Employee, Department>();
        return services.BuildServiceProvider();
    }

    // Includes

    [Fact]
    public async Task FindById_OfAUserTheRequestSessionHoldsAsAnInclude_FindsIt()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await PutOutsideTheStoreAsync(new OrderWithCustomer { CustomerId = userId }, "orders/1");

        await using var scope = NewScope();
        await RequestSession(scope).LoadAsync<OrderWithCustomer>("orders/1", i => i.IncludeDocuments(o => o.CustomerId));
        Assert.True(RequestSession(scope).Advanced.IsLoaded(userId));

        Assert.Equal(userId, (await Users(scope).FindByIdAsync(userId))?.Id);
        Assert.Equal(userId, (await Users(scope).FindByEmailAsync("alice@example.com"))?.Id);
        Assert.Equal(userId, (await Users(scope).FindByNameAsync("alice"))?.Id);
    }

    [Fact]
    public async Task FindById_OfAnIncludedDocumentOfAnotherCollection_ReturnsNullAndLeavesItUntracked()
    {
        var roleId = await CreateRoleAsync("Admin");
        await PutOutsideTheStoreAsync(new OrderWithCustomer { CustomerId = roleId }, "orders/1");

        await using var scope = NewScope();
        await RequestSession(scope).LoadAsync<OrderWithCustomer>("orders/1", i => i.IncludeDocuments(o => o.CustomerId));

        Assert.Null(await Users(scope).FindByIdAsync(roleId));
        Assert.DoesNotContain(RequestSession(scope).Advanced.GetTrackedEntities(), e => e.Value.Entity is TestUser);
    }

    // Instances of another collection

    [Fact]
    public async Task Create_OfAUserSubclassSavedInAnotherCollection_ThrowsAndSavesNothing()
    {
        await using var scope = NewScope();
        var admin = new AdminUser { Email = "admin@example.com", UserName = "admin" };

        var e = await Assert.ThrowsAsync<InvalidOperationException>(() => Users(scope).CreateAsync(admin));
        Assert.Contains("AdminUsers", e.Message);
        Assert.Null(await CompareExchangeValueOf(Conventions.CompareExchangeKeyFor("admin@example.com")));
        using var session = Store.OpenAsyncSession();
        Assert.Equal(0, await session.Query<AdminUser>().CountAsync());
    }

    [Fact]
    public async Task Update_OfAUserSubclassInstance_Throws()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        var stored = (await LoadFresh(userId))!;
        var admin = new AdminUser
        {
            Id = userId, Email = stored.Email, UserName = stored.UserName, ConcurrencyStamp = stored.ConcurrencyStamp
        };

        await using var scope = NewScope();
        await Assert.ThrowsAsync<InvalidOperationException>(() => Users(scope).UpdateAsync(admin));
        Assert.Equal(stored.ConcurrencyStamp, (await LoadFresh(userId))!.ConcurrencyStamp);
    }

    [Fact]
    public async Task Create_OfARoleSubclassSavedInAnotherCollection_Throws()
    {
        await using var scope = NewScope();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Roles(scope).CreateAsync(new AdminRole { Name = "Admin" }));
        Assert.Null(await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("ADMIN")));
    }

    // Null entries saved outside the store

    [Fact]
    public async Task NullLoginEntry_IsIgnored()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await PatchOutsideTheStoreAsync(userId,
            "this.Logins = [null, { LoginProvider: 'Google', ProviderKey: 'k', ProviderDisplayName: 'G' }];");

        await using var scope = NewScope();
        var user = await Users(scope).FindByLoginAsync("Google", "k");
        Assert.Equal(userId, user?.Id);
        Assert.Single(await Users(scope).GetLoginsAsync(user!));
        AssertSucceeded(await Users(scope).RemoveLoginAsync(user!, "Google", "k"));
        Assert.Empty((await LoadFresh(userId))!.Logins);
    }

    [Fact]
    public async Task NullClaimEntry_IsIgnored_AndSignInWorks()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await PatchOutsideTheStoreAsync(userId, "this.Claims = [null, { Type: 'dept', Value: 'sales' }];");

        await using var scope = NewScope();
        var user = (await Users(scope).FindByIdAsync(userId))!;
        var claim = Assert.Single(await Users(scope).GetClaimsAsync(user));
        Assert.Equal(("dept", "sales"), (claim.Type, claim.Value));
        var principal = await scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>()
            .CreateAsync(user);
        Assert.True(principal.HasClaim("dept", "sales"));
        AssertSucceeded(await Users(scope).RemoveClaimAsync(user, new Claim("dept", "sales")));
    }

    [Fact]
    public async Task NullTokenPasskeyAndRecoveryCodeEntries_AreIgnored()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await PatchOutsideTheStoreAsync(userId,
            "this.Tokens = [null, { UserId: this['@metadata']['@id'], LoginProvider: 'p', Name: 'n', Value: 'v' }];" +
            "this.Passkeys = [null]; this.TwoFactorRecoveryCodes = [null, 'code'];");

        await using var scope = NewScope();
        var user = (await Users(scope).FindByIdAsync(userId))!;
        Assert.Equal("v", await Users(scope).GetAuthenticationTokenAsync(user, "p", "n"));
        Assert.Empty(await Users(scope).GetPasskeysAsync(user));
        Assert.Null(await Users(scope).GetPasskeyAsync(user, [1, 2, 3]));
        Assert.Equal(1, await Users(scope).CountRecoveryCodesAsync(user));
        AssertSucceeded(await Users(scope).RemoveAuthenticationTokenAsync(user, "p", "n"));
    }

    [Fact]
    public async Task NullRoleAndRoleClaimEntries_AreIgnored()
    {
        var roleId = await CreateRoleAsync("Admin");
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");
        await PatchOutsideTheStoreAsync(roleId, "this.Claims = [null, { Type: 'perm', Value: 'all' }];");
        await Store.Operations.SendAsync(new PatchOperation(userId, null, new PatchRequest
        {
            Script = "this.Roles = [null, args.roleId];", Values = { ["roleId"] = roleId }
        }));

        await using var scope = NewScope();
        var user = (await Users(scope).FindByIdAsync(userId))!;
        Assert.Equal(["Admin"], await Users(scope).GetRolesAsync(user));
        var role = (await Roles(scope).FindByIdAsync(roleId))!;
        Assert.Single(await Roles(scope).GetClaimsAsync(role));
        var principal = await scope.ServiceProvider.GetRequiredService<IUserClaimsPrincipalFactory<TestUser>>()
            .CreateAsync(user);
        Assert.True(principal.HasClaim("perm", "all"));
    }

    // Deleting a removed user while a new one takes its ID

    [Fact]
    public async Task Delete_OfARemovedUser_RacingACreateWithItsId_LeavesTheNewUsersReservations()
    {
        const string userId = "TestUsers/alice";
        await PutOutsideTheStoreAsync(new TestUser { Email = "alice@example.com", UserName = "alice" }, userId);
        await using (var scope = NewScope())
        {
            AssertSucceeded(await Users(scope).DeleteAsync((await Users(scope).FindByIdAsync(userId))!));
        }

        // Saved again outside the store, then removed outside the store: the stamp value stays "deleted".
        await PutOutsideTheStoreAsync(new TestUser { Email = "alice@example.com", UserName = "alice" }, userId);
        var copy = (await LoadFresh(userId))!;
        await DeleteOutsideTheStoreAsync(userId);

        // A create with the ID and email commits after the barrier, before the reservations are read.
        await using (var scope = NewScope())
        using (Race(a => UrlHas(a, "cmpxchg") && UrlHas(a, "emails/alice") && !UrlHas(a, "userstamps"), async () =>
               {
                   await using var other = NewScope();
                   AssertSucceeded(await Users(other).CreateAsync(
                       new TestUser { Id = userId, Email = "alice@example.com", UserName = "alice" }));
               }))
        {
            await Users(scope).DeleteAsync(copy);
        }

        Assert.NotNull(await LoadFresh(userId));
        Assert.Equal(userId, await CompareExchangeValueOf(Conventions.CompareExchangeKeyFor("alice@example.com")));
        Assert.Equal(userId, await CompareExchangeValueOf(Conventions.UserNameCompareExchangeKeyFor("alice")));
        Assert.NotNull(await CompareExchangeValueOf(Conventions.ConcurrencyStampCompareExchangeKeyFor(userId)));
    }

    // Other user and role types in the same database

    [Fact]
    public async Task AnotherUserType_CantTakeTheReservationsOfALiveUser()
    {
        var customerId = await CreateUserAsync("x@example.com", userName: "x");

        await using var provider = OtherAppServices();
        await using var scope = provider.CreateAsyncScope();
        var employees = scope.ServiceProvider.GetRequiredService<UserManager<Employee>>();

        var sameEmail = await employees.CreateAsync(new Employee { Email = "x@example.com", UserName = "employee" });
        Assert.Contains(sameEmail.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateEmail));
        var sameName = await employees.CreateAsync(new Employee { Email = "y@example.com", UserName = "x" });
        Assert.Contains(sameName.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateUserName));

        Assert.Equal(customerId, await CompareExchangeValueOf(Conventions.CompareExchangeKeyFor("x@example.com")));
        Assert.Equal(customerId, await CompareExchangeValueOf(Conventions.UserNameCompareExchangeKeyFor("x")));
    }

    [Fact]
    public async Task AnotherRoleType_CantTakeTheNameOfALiveRole()
    {
        var roleId = await CreateRoleAsync("Admin");

        await using var provider = OtherAppServices();
        await using var scope = provider.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<RoleManager<Department>>()
            .CreateAsync(new Department { Name = "Admin" });

        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateRoleName));
        Assert.Equal(roleId, await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("ADMIN")));
    }

    // Deletes failing after they committed

    [Fact]
    public async Task UserDelete_FailingAfterItCommitted_StopsTrackingTheUser()
    {
        var userId = await CreateUserAsync("alice@example.com", userName: "alice");

        await using var scope = NewScope();
        var user = (await Users(scope).FindByIdAsync(userId))!;
        using (FailNextSaveAfterCommit())
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => Users(scope).DeleteAsync(user));
        }

        Assert.Null(await LoadFresh(userId));
        Assert.False(RequestSession(scope).Advanced.IsLoaded(userId));
    }

    [Fact]
    public async Task RoleDelete_FailingAfterItCommitted_StopsTrackingTheRole()
    {
        var roleId = await CreateRoleAsync("Admin");

        await using var scope = NewScope();
        // The store reads roles through its own sessions; here the app loaded it into the request session.
        var role = await RequestSession(scope).LoadAsync<TestRole>(roleId);
        using (FailNextSaveAfterCommit())
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => Roles(scope).DeleteAsync(role));
        }

        Assert.Null(await Store.OpenAsyncSession().LoadAsync<TestRole>(roleId));
        Assert.False(RequestSession(scope).Advanced.IsLoaded(roleId));
    }
}
