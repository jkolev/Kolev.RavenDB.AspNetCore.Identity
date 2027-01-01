using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>Timeouts, preset IDs, data changed outside the store, and custom error describers.</summary>
public class StoreRobustnessTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private static RoleManager<TestRole> Roles(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>();

    private async Task DeleteOutsideTheStoreAsync(string id)
    {
        using var session = Store.OpenAsyncSession();
        session.Delete(id);
        await session.SaveChangesAsync();
    }

    private async Task<string?> CompareExchangeValueOf(string key) =>
        (await Store.Operations.SendAsync(new GetCompareExchangeValueOperation<string>(key)))?.Value;

    /// <summary>Throws after the server commits, like a timeout on a save that went through.</summary>
    private sealed class FailAfterCommitUserStore(IAsyncDocumentSession session)
        : RavenUserStore<TestUser>(session, NullLogger<RavenUserStore<TestUser>>.Instance)
    {
        public bool Fail { get; set; } = true;

        protected override IAsyncDocumentSession OpenClusterWideSession()
        {
            var writeSession = base.OpenClusterWideSession();
            writeSession.Advanced.OnAfterSaveChanges += (_, _) =>
            {
                if (Fail)
                {
                    throw new TimeoutException("Simulated timeout after commit");
                }
            };
            return writeSession;
        }
    }

    /// <summary>Runs <see cref="BeforeSave"/> once, just before CreateAsync's save is sent.</summary>
    private sealed class RacingUserStore(IAsyncDocumentSession session, IdentityErrorDescriber describer)
        : RavenUserStore<TestUser>(session, NullLogger<RavenUserStore<TestUser>>.Instance, describer)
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

    private sealed class RenamedConcurrencyFailureDescriber : IdentityErrorDescriber
    {
        public override IdentityError ConcurrencyFailure() => new() { Code = "Conflict", Description = "Conflict" };
    }

    [Fact]
    public async Task Update_FailingAfterCommit_KeepsTheNewStampSoARetrySucceeds()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using var scope = NewScope();
        var store = new FailAfterCommitUserStore(RequestSession(scope));
        var user = (await store.FindByIdAsync(id, CancellationToken.None))!;
        user.DisplayName = "First";
        await Assert.ThrowsAsync<TimeoutException>(() => store.UpdateAsync(user, CancellationToken.None));

        // The save went through, and the instance still matches it.
        Assert.Equal(user.ConcurrencyStamp, (await LoadFresh(id))!.ConcurrencyStamp);

        store.Fail = false;
        user.DisplayName = "Second";
        AssertSucceeded(await store.UpdateAsync(user, CancellationToken.None));
        Assert.Equal("Second", (await LoadFresh(id))!.DisplayName);
    }

    [Fact]
    public async Task FindById_AfterAMissInTheSameRequest_FindsAUserCreatedWithThatId()
    {
        await using var scope = NewScope();
        var users = Users(scope);
        Assert.Null(await users.FindByIdAsync("TestUsers/alice"));

        AssertSucceeded(await users.CreateAsync(
            new TestUser { Id = "TestUsers/alice", Email = "alice@example.com", UserName = "alice" }));

        Assert.Equal("alice", (await users.FindByIdAsync("TestUsers/alice"))?.UserName);
    }

    [Theory]
    [InlineData("TestUsers/")]
    [InlineData("TestUsers|")]
    public async Task CreateUser_WithAPresetIdEndingInSlashOrPipe_ThrowsBeforeWritingAnything(string id)
    {
        await using var scope = NewScope();
        var user = new TestUser { Id = id, Email = "alice@example.com", UserName = "alice" };

        var e = await Assert.ThrowsAsync<ArgumentException>(() => Users(scope).CreateAsync(user));

        Assert.Contains(id, e.Message);
        Assert.Equal(0, await UserDocumentCount());
        Assert.Null(await ReservationFor("alice@example.com"));
    }

    [Theory]
    [InlineData("TestRoles/")]
    [InlineData("TestRoles|")]
    public async Task CreateRole_WithAPresetIdEndingInSlashOrPipe_ThrowsBeforeWritingAnything(string id)
    {
        await using var scope = NewScope();

        await Assert.ThrowsAsync<ArgumentException>(() => Roles(scope).CreateAsync(new TestRole { Id = id, Name = "Admin" }));

        Assert.Null(await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("ADMIN")));
    }

    [Fact]
    public async Task CreateRole_WithThePresetIdOfARoleSavedOutsideTheStore_ReturnsDuplicateRoleIdAndKeepsIt()
    {
        using (var session = Store.OpenAsyncSession())
        {
            await session.StoreAsync(new TestRole { Name = "Seeded", NormalizedName = "SEEDED", Description = "seeded" },
                "TestRoles/admin");
            await session.SaveChangesAsync();
        }

        await using var scope = NewScope();
        var result = await Roles(scope).CreateAsync(new TestRole { Id = "TestRoles/admin", Name = "Other" });

        Assert.Contains(result.Errors, e => e.Code == RavenRoleStore<TestRole, TestUser>.DuplicateRoleIdCode);
        using var check = Store.OpenAsyncSession();
        Assert.Equal("seeded", (await check.LoadAsync<TestRole>("TestRoles/admin"))!.Description);
        Assert.Null(await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("OTHER")));
    }

    [Fact]
    public async Task UpdateRole_StoredWithANameEndingInSlash_CanStillChangeItsClaims()
    {
        string id;
        await using (var scope = NewScope())
        {
            var role = new TestRole { Name = "Admins" };
            AssertSucceeded(await Roles(scope).CreateAsync(role));
            id = role.Id!;
        }

        // A name the store would refuse now, saved before the check existed.
        await Store.Operations.SendAsync(new PatchOperation(id, null,
            new PatchRequest { Script = "this.Name = 'Admins/'; this.NormalizedName = 'ADMINS/';" }));

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var role = (await roles.FindByIdAsync(id))!;
            AssertSucceeded(await roles.AddClaimAsync(role, new Claim("permission", "all")));
        }

        using var check = Store.OpenAsyncSession();
        Assert.Equal("all", Assert.Single((await check.LoadAsync<TestRole>(id))!.Claims).Value);
    }

    [Fact]
    public async Task CreateUser_WhoseReservationsBelongToAUserDeletedOutsideTheStore_TakesThemOver()
    {
        var oldId = await CreateUserAsync("alice@example.com", userName: "alice");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.AddLoginAsync((await users.FindByIdAsync(oldId))!,
                new UserLoginInfo("Google", "google-key", "Google")));
        }

        await DeleteOutsideTheStoreAsync(oldId);

        string newId;
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = new TestUser { Email = "alice@example.com", UserName = "alice" };
            AssertSucceeded(await users.CreateAsync(user));
            AssertSucceeded(await users.AddLoginAsync(user, new UserLoginInfo("Google", "google-key", "Google")));
            newId = user.Id!;
        }

        Assert.NotEqual(oldId, newId);
        Assert.Equal(newId, await ReservationFor("alice@example.com"));
        Assert.Equal(newId, await UserNameReservationFor("alice"));

        await using (var scope = NewScope())
        {
            Assert.Equal(newId, (await Users(scope).FindByLoginAsync("Google", "google-key"))?.Id);
        }
    }

    [Fact]
    public async Task ChangeEmail_ToOneReservedByAUserDeletedOutsideTheStore_TakesItOver()
    {
        var oldId = await CreateUserAsync("alice@example.com", userName: "alice");
        var bobId = await CreateUserAsync("bob@example.com", userName: "bob");
        await DeleteOutsideTheStoreAsync(oldId);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.SetEmailAsync((await users.FindByIdAsync(bobId))!, "alice@example.com"));
        }

        Assert.Equal(bobId, await ReservationFor("alice@example.com"));
        Assert.Null(await ReservationFor("bob@example.com"));
    }

    [Fact]
    public async Task ReservationOfAUserThatStillExists_IsNotTakenOver()
    {
        await CreateUserAsync("alice@example.com", userName: "alice");

        await using var scope = NewScope();
        var result = await UserStore(scope).CreateAsync(
            new TestUser { Email = "alice@example.com", UserName = "alice2" }, CancellationToken.None);

        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.DuplicateEmail));
    }

    [Fact]
    public async Task CreateRole_WhoseNameBelongsToARoleDeletedOutsideTheStore_TakesItOver()
    {
        string oldId;
        await using (var scope = NewScope())
        {
            var role = new TestRole { Name = "Admin" };
            AssertSucceeded(await Roles(scope).CreateAsync(role));
            oldId = role.Id!;
        }

        await DeleteOutsideTheStoreAsync(oldId);

        await using (var scope = NewScope())
        {
            var role = new TestRole { Name = "Admin" };
            AssertSucceeded(await Roles(scope).CreateAsync(role));
            Assert.Equal(role.Id, await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("ADMIN")));
            Assert.Equal(role.Id, (await Roles(scope).FindByNameAsync("ADMIN"))?.Id);
        }
    }

    [Fact]
    public async Task RenameRole_ToANameOfARoleDeletedOutsideTheStore_TakesItOver()
    {
        string oldId, editorId;
        await using (var scope = NewScope())
        {
            var admin = new TestRole { Name = "Admin" };
            var editor = new TestRole { Name = "Editor" };
            AssertSucceeded(await Roles(scope).CreateAsync(admin));
            AssertSucceeded(await Roles(scope).CreateAsync(editor));
            (oldId, editorId) = (admin.Id!, editor.Id!);
        }

        await DeleteOutsideTheStoreAsync(oldId);

        await using (var scope = NewScope())
        {
            var roles = Roles(scope);
            var editor = (await roles.FindByIdAsync(editorId))!;
            await roles.SetRoleNameAsync(editor, "Admin");
            AssertSucceeded(await roles.UpdateAsync(editor));
        }

        Assert.Equal(editorId, await CompareExchangeValueOf(Conventions.RoleNameCompareExchangeKeyFor("ADMIN")));
    }

    [Fact]
    public async Task UserWithNullLists_CanBeReadUpdatedAndDeleted()
    {
        var id = await CreateUserAsync("alice@example.com");
        // As in a document written by hand or by older code.
        await Store.Operations.SendAsync(new PatchOperation(id, null,
            new PatchRequest { Script = "this.Logins = null; this.Claims = null; this.Roles = null;" }));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = (await users.FindByIdAsync(id))!;
            Assert.Empty(await users.GetLoginsAsync(user));
            Assert.Empty(await users.GetClaimsAsync(user));
            Assert.Empty(await users.GetRolesAsync(user));

            user.DisplayName = "Alice";
            AssertSucceeded(await users.UpdateAsync(user));
        }

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.DeleteAsync((await users.FindByIdAsync(id))!));
        }

        Assert.Null(await LoadFresh(id));
    }

    [Fact]
    public async Task CreateUser_LosingAPresetIdRace_ReturnsDuplicateUserIdEvenWithACustomDescriber()
    {
        await using var scope = NewScope();
        var store = new RacingUserStore(RequestSession(scope), new RenamedConcurrencyFailureDescriber())
        {
            // Another create takes the same ID after this one's checks.
            BeforeSave = async () =>
            {
                await using var other = NewScope();
                var result = await UserStore(other).CreateAsync(
                    new TestUser { Id = "TestUsers/alice", Email = "other@example.com", UserName = "other" },
                    CancellationToken.None);
                Assert.True(result.Succeeded);
            }
        };

        var result = await store.CreateAsync(
            new TestUser { Id = "TestUsers/alice", Email = "alice@example.com", UserName = "alice" },
            CancellationToken.None);

        Assert.Contains(result.Errors, e => e.Code == RavenUserStore<TestUser>.DuplicateUserIdCode);
        Assert.Equal("other@example.com", (await LoadFresh("TestUsers/alice"))!.Email);
    }
}
