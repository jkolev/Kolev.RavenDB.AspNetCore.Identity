using Microsoft.Extensions.Logging.Abstractions;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>Placeholder reservations, preset IDs and users without an email address.</summary>
public class UserStoreCreateEdgeCaseTests : IdentityTestBase
{
    private Task PutPlaceholder(string key) =>
        Store.Operations.SendAsync(new PutCompareExchangeValueOperation<string>(key, string.Empty, 0));

    [Fact]
    public async Task Create_ClaimsEmptyPlaceholderReservations()
    {
        await PutPlaceholder("emails/legacy@example.com");
        await PutPlaceholder("usernames/legacy@example.com");

        var id = await CreateUserAsync("legacy@example.com");

        Assert.Equal(id, await ReservationFor("legacy@example.com"));
        Assert.Equal(id, await UserNameReservationFor("legacy@example.com"));
        await using var scope = NewScope();
        Assert.Equal(id, (await Users(scope).FindByEmailAsync("legacy@example.com"))?.Id);
    }

    [Fact]
    public async Task Update_ToEmailWithEmptyPlaceholder_ClaimsIt()
    {
        var id = await CreateUserAsync("alice@example.com", userName: "alice");
        await PutPlaceholder("emails/new@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var result = await users.SetEmailAsync((await users.FindByIdAsync(id))!, "new@example.com");
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal(id, await ReservationFor("new@example.com"));
        Assert.Null(await ReservationFor("alice@example.com"));
    }

    [Fact]
    public async Task Create_WithPresetIdOfExistingUser_ReturnsDuplicateUserIdAndKeepsTheOriginal()
    {
        await using (var scope = NewScope())
        {
            var alice = new TestUser { Id = "TestUsers/fixed", Email = "alice@example.com", UserName = "alice" };
            var created = await Users(scope).CreateAsync(alice);
            Assert.True(created.Succeeded, string.Join(", ", created.Errors.Select(e => e.Code)));
            Assert.Equal("TestUsers/fixed", alice.Id);
        }

        var bob = new TestUser { Id = "TestUsers/fixed", Email = "bob@example.com", UserName = "bob" };
        await using (var scope = NewScope())
        {
            var result = await Users(scope).CreateAsync(bob);
            Assert.False(result.Succeeded);
            Assert.Contains(result.Errors, e => e.Code == RavenUserStore<TestUser>.DuplicateUserIdCode);
        }

        Assert.Equal("TestUsers/fixed", bob.Id);
        Assert.Equal("alice@example.com", (await LoadFresh("TestUsers/fixed"))!.Email);
        Assert.Equal("TestUsers/fixed", await ReservationFor("alice@example.com"));
        Assert.Null(await ReservationFor("bob@example.com"));
    }

    [Fact]
    public async Task Create_WithPresetId_FailingOnDuplicateEmail_KeepsThePresetId()
    {
        await CreateUserAsync("alice@example.com");

        var duplicate = new TestUser { Id = "TestUsers/preset", Email = "alice@example.com", UserName = "other" };
        await using var scope = NewScope();
        var result = await UserStore(scope).CreateAsync(duplicate, CancellationToken.None);

        Assert.Contains(result.Errors, e => e.Code == "DuplicateEmail");
        Assert.Equal("TestUsers/preset", duplicate.Id);
        Assert.Equal("other", duplicate.UserName);
        Assert.Null(await LoadFresh("TestUsers/preset"));
    }

    [Fact]
    public async Task Create_WithoutEmail_SucceedsWithoutEmailReservation()
    {
        var user = new TestUser { UserName = "Bob" };
        await using (var scope = NewScope())
        {
            // Straight to the store: the base setup's RequireUniqueEmail would reject it in the validator.
            var result = await UserStore(scope).CreateAsync(user, CancellationToken.None);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        var stored = await LoadFresh(user.Id!);
        Assert.Equal("bob", stored!.UserName);
        Assert.Equal(string.Empty, stored.Email);
        Assert.Equal(user.Id, await UserNameReservationFor("bob"));
    }

    [Fact]
    public async Task Update_ClearingAndAddingEmail_ReleasesAndReservesIt()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var user = await store.FindByIdAsync(id, CancellationToken.None);
            await ((Microsoft.AspNetCore.Identity.IUserEmailStore<TestUser>)store)
                .SetEmailAsync(user!, null, CancellationToken.None);
            var result = await store.UpdateAsync(user!, CancellationToken.None);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Null(await ReservationFor("alice@example.com"));
        Assert.Equal(id, await UserNameReservationFor("alice@example.com"));
        Assert.Equal(string.Empty, (await LoadFresh(id))!.Email);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var result = await users.SetEmailAsync((await users.FindByIdAsync(id))!, "alice2@example.com");
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal(id, await ReservationFor("alice2@example.com"));
        // The user name followed the old email only while they matched; with no email, it stays put.
        Assert.Equal("alice@example.com", (await LoadFresh(id))!.UserName);
    }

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

    [Fact]
    public async Task Create_FailingAfterCommit_KeepsIdSoARetryReportsDuplicateUserId()
    {
        var user = new TestUser { Email = "alice@example.com", UserName = "alice" };

        await using var scope = NewScope();
        var store = new FailAfterCommitUserStore(RequestSession(scope));
        await Assert.ThrowsAsync<TimeoutException>(() => store.CreateAsync(user, CancellationToken.None));

        Assert.NotNull(user.Id);
        Assert.Equal("alice@example.com", (await LoadFresh(user.Id!))!.Email);

        store.Fail = false;
        var retry = await store.CreateAsync(user, CancellationToken.None);
        Assert.Contains(retry.Errors, e => e.Code == RavenUserStore<TestUser>.DuplicateUserIdCode);
    }
}
