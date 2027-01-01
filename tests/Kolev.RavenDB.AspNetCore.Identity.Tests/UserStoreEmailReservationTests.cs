using Raven.Client.Documents.Operations.CompareExchange;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class UserStoreEmailReservationTests : IdentityTestBase
{
    [Fact]
    public async Task Create_StoresUserAndReservesEmail()
    {
        var id = await CreateUserAsync("Alice@Example.com");

        Assert.Equal(id, await ReservationFor("alice@example.com"));
        Assert.Equal(id, await UserNameReservationFor("alice@example.com"));
        var stored = await LoadFresh(id);
        Assert.NotNull(stored);
        Assert.Equal("alice@example.com", stored.Email);
        Assert.False(string.IsNullOrEmpty(stored.ConcurrencyStamp));
    }

    [Fact]
    public async Task Create_DuplicateEmail_ThroughUserManager_ReturnsDuplicateEmail()
    {
        // Regression: GetUserIdAsync threw for unsaved users, crashing UserValidator.
        await CreateUserAsync("alice@example.com");

        await using var scope = NewScope();
        var result = await Users(scope).CreateAsync(
            new TestUser { Email = "ALICE@example.com", UserName = "someone-else" });

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "DuplicateEmail");
        Assert.Equal(1, await UserDocumentCount());
    }

    [Fact]
    public async Task Create_DuplicateEmail_AtStoreLevel_WritesNothing()
    {
        // Bypasses UserValidator, like a race between two requests.
        var firstId = await CreateUserAsync("alice@example.com");

        await using var scope = NewScope();
        var duplicate = new TestUser { Email = "alice@example.com", UserName = "other" };
        var result = await UserStore(scope).CreateAsync(duplicate, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "DuplicateEmail");
        Assert.Null(duplicate.Id);
        Assert.Equal(1, await UserDocumentCount());
        Assert.Equal(firstId, await ReservationFor("alice@example.com"));
    }

    [Fact]
    public async Task Create_ConcurrentSameEmail_ExactlyOneSucceeds()
    {
        const int attempts = 10;

        var results = await Task.WhenAll(Enumerable.Range(0, attempts).Select(async i =>
        {
            await using var scope = NewScope();
            var user = new TestUser { Email = "race@example.com", UserName = $"racer{i}" };
            var result = await UserStore(scope).CreateAsync(user, CancellationToken.None);
            return (result, user.Id);
        }));

        var winners = results.Where(r => r.result.Succeeded).ToList();
        Assert.Single(winners);
        Assert.All(results.Where(r => !r.result.Succeeded),
            r => Assert.Contains(r.result.Errors, e => e.Code == "DuplicateEmail"));
        Assert.Equal(1, await UserDocumentCount());
        Assert.Equal(winners[0].Id, await ReservationFor("race@example.com"));
    }

    [Fact]
    public async Task ChangeEmail_MovesTheEmailReservation_AndLeavesTheUserNameAlone()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(id);
            var result = await users.SetEmailAsync(user!, "Alice.New@Example.com");
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

            // The app's save-changes middleware; must not conflict with the store's write.
            await RequestSession(scope).SaveChangesAsync();
        }

        Assert.Null(await ReservationFor("alice@example.com"));
        Assert.Equal(id, await ReservationFor("alice.new@example.com"));
        // The user name was the old email, but it only changes through SetUserNameAsync, which validates it.
        Assert.Equal(id, await UserNameReservationFor("alice@example.com"));
        Assert.Null(await UserNameReservationFor("alice.new@example.com"));

        var stored = await LoadFresh(id);
        Assert.Equal("alice.new@example.com", stored!.Email);
        Assert.Equal("alice@example.com", stored.UserName);

        await using var lookupScope = NewScope();
        var found = await Users(lookupScope).FindByEmailAsync("ALICE.NEW@EXAMPLE.COM");
        Assert.Equal(id, found?.Id);
    }

    [Fact]
    public async Task ChangeEmail_ToTakenEmail_AtStoreLevel_ReturnsDuplicateAndChangesNothing()
    {
        var aliceId = await CreateUserAsync("alice@example.com");
        var bobId = await CreateUserAsync("bob@example.com", userName: "bob");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var bob = await store.FindByIdAsync(bobId, CancellationToken.None);
            bob!.Email = "alice@example.com";

            var result = await store.UpdateAsync(bob, CancellationToken.None);

            Assert.False(result.Succeeded);
            Assert.Contains(result.Errors, e => e.Code == "DuplicateEmail");
            Assert.Equal("bob", bob.UserName);
        }

        Assert.Equal("bob@example.com", (await LoadFresh(bobId))!.Email);
        Assert.Equal(aliceId, await ReservationFor("alice@example.com"));
        Assert.Equal(bobId, await ReservationFor("bob@example.com"));
    }

    [Fact]
    public async Task Update_WithStaleConcurrencyStamp_ReturnsConcurrencyFailure()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using var staleScope = NewScope();
        var staleUsers = Users(staleScope);
        var staleCopy = await staleUsers.FindByIdAsync(id);

        await using (var otherScope = NewScope())
        {
            var users = Users(otherScope);
            var fresh = await users.FindByIdAsync(id);
            Assert.True((await users.SetPhoneNumberAsync(fresh!, "111")).Succeeded);
        }

        var result = await staleUsers.SetPhoneNumberAsync(staleCopy!, "222");

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Equal("111", (await LoadFresh(id))!.PhoneNumber);
    }

    [Fact]
    public async Task Delete_RemovesDocumentAndReservation_AndRequestSessionDoesNotResurrectIt()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(id);
            user!.DisplayName = "dirty, tracked by the request session";

            var result = await users.DeleteAsync(user);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

            // The app's save-changes middleware.
            await RequestSession(scope).SaveChangesAsync();
        }

        Assert.Null(await LoadFresh(id));
        Assert.Null(await ReservationFor("alice@example.com"));
        Assert.Null(await UserNameReservationFor("alice@example.com"));

        // The email can be registered again.
        await CreateUserAsync("alice@example.com");
    }

    [Fact]
    public async Task FindByEmail_LegacyEmptyReservation_ReturnsNull()
    {
        await Store.Operations.SendAsync(
            new PutCompareExchangeValueOperation<string>("emails/legacy@example.com", string.Empty, 0));

        await using var scope = NewScope();
        Assert.Null(await Users(scope).FindByEmailAsync("LEGACY@EXAMPLE.COM"));
    }

    [Fact]
    public async Task Delete_WithStaleConcurrencyStamp_ReturnsConcurrencyFailureAndKeepsUser()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using var staleScope = NewScope();
        var staleUsers = Users(staleScope);
        var staleCopy = await staleUsers.FindByIdAsync(id);

        await using (var otherScope = NewScope())
        {
            var users = Users(otherScope);
            Assert.True((await users.SetPhoneNumberAsync((await users.FindByIdAsync(id))!, "111")).Succeeded);
        }

        var result = await staleUsers.DeleteAsync(staleCopy!);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.NotNull(await LoadFresh(id));
        Assert.Equal(id, await ReservationFor("alice@example.com"));
    }
}
