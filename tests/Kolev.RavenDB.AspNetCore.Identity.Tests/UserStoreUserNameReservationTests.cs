using Raven.Client.Documents;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class UserStoreUserNameReservationTests : IdentityTestBase
{
    [Fact]
    public async Task FindByName_ImmediatelyAfterCreate_FindsUser_WithoutWaitingForIndexes()
    {
        var id = await CreateUserAsync("bob@example.com", userName: "Bob");

        Assert.Equal(id, await UserNameReservationFor("bob"));

        await using var scope = NewScope();
        var found = await Users(scope).FindByNameAsync("BOB");
        Assert.Equal(id, found?.Id);
    }

    [Fact]
    public async Task Create_DuplicateUserName_AtStoreLevel_ReturnsDuplicateUserNameAndWritesNothing()
    {
        // Bypasses UserValidator, like the stale-index race that used to let duplicates through.
        var firstId = await CreateUserAsync("bob@example.com", userName: "bob");

        await using var scope = NewScope();
        var duplicate = new TestUser { Email = "other@example.com", UserName = "BOB" };
        var result = await UserStore(scope).CreateAsync(duplicate, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == "DuplicateUserName");
        Assert.Null(duplicate.Id);
        Assert.Equal("BOB", duplicate.UserName);
        Assert.Equal(1, await UserDocumentCount());
        Assert.Null(await ReservationFor("other@example.com"));
        Assert.Equal(firstId, await UserNameReservationFor("bob"));
    }

    [Fact]
    public async Task Create_ConcurrentSameUserName_ExactlyOneSucceeds()
    {
        const int attempts = 10;

        var results = await Task.WhenAll(Enumerable.Range(0, attempts).Select(async i =>
        {
            await using var scope = NewScope();
            var user = new TestUser { Email = $"racer{i}@example.com", UserName = "racer" };
            var result = await UserStore(scope).CreateAsync(user, CancellationToken.None);
            return (result, user.Id);
        }));

        var winners = results.Where(r => r.result.Succeeded).ToList();
        Assert.Single(winners);
        Assert.All(results.Where(r => !r.result.Succeeded),
            r => Assert.Contains(r.result.Errors, e => e.Code == "DuplicateUserName"));
        Assert.Equal(1, await UserDocumentCount());
        Assert.Equal(winners[0].Id, await UserNameReservationFor("racer"));
    }

    [Fact]
    public async Task ChangeUserName_MovesReservation()
    {
        var id = await CreateUserAsync("bob@example.com", userName: "bob");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByIdAsync(id);
            var result = await users.SetUserNameAsync(user!, "Robert");
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Null(await UserNameReservationFor("bob"));
        Assert.Equal(id, await UserNameReservationFor("robert"));
        Assert.Equal(id, await ReservationFor("bob@example.com"));

        await using var lookupScope = NewScope();
        Assert.Equal(id, (await Users(lookupScope).FindByNameAsync("ROBERT"))?.Id);
        Assert.Null(await Users(lookupScope).FindByNameAsync("BOB"));
    }

    [Fact]
    public async Task ChangeUserName_ToTakenName_AtStoreLevel_ReturnsDuplicateAndChangesNothing()
    {
        var aliceId = await CreateUserAsync("alice@example.com", userName: "alice");
        var bobId = await CreateUserAsync("bob@example.com", userName: "bob");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var bob = await store.FindByIdAsync(bobId, CancellationToken.None);
            bob!.UserName = "alice";

            var result = await store.UpdateAsync(bob, CancellationToken.None);

            Assert.False(result.Succeeded);
            var error = Assert.Single(result.Errors);
            Assert.Equal("DuplicateUserName", error.Code);
            Assert.Contains("alice", error.Description);
            Assert.Equal("alice", bob.UserName); // only the store's own changes are undone
        }

        Assert.Equal("bob", (await LoadFresh(bobId))!.UserName);
        Assert.Equal(aliceId, await UserNameReservationFor("alice"));
        Assert.Equal(bobId, await UserNameReservationFor("bob"));
    }

    [Fact]
    public async Task LegacyUserWithoutReservation_IsFoundByIndex_AndBackfilledOnUpdate()
    {
        // Saved by an earlier version: email reserved, user name not.
        string id;
        using (var session = Store.OpenAsyncSession())
        {
            var legacy = new TestUser { Email = "legacy@example.com", UserName = "legacy" };
            await session.StoreAsync(legacy);
            await session.SaveChangesAsync();
            id = legacy.Id!;
        }

        await Store.Operations.SendAsync(
            new Raven.Client.Documents.Operations.CompareExchange.PutCompareExchangeValueOperation<string>(
                "emails/legacy@example.com", id, 0));

        // Build the fallback query's auto-index first so the lookup is deterministic.
        using (var session = Store.OpenAsyncSession())
        {
            await session.Query<TestUser>()
                .Customize(x => x.WaitForNonStaleResults())
                .Where(u => u.UserName == "legacy")
                .ToListAsync();
        }

        Assert.Null(await UserNameReservationFor("legacy"));

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = await users.FindByNameAsync("LEGACY");
            Assert.Equal(id, user?.Id);

            var result = await users.SetPhoneNumberAsync(user!, "123");
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal(id, await UserNameReservationFor("legacy"));
    }

    [Fact]
    public async Task LegacyDuplicateUserName_DoesNotBlockRoutineUpdates()
    {
        // Two users saved by an earlier version with the same user name; the first one holds the reservation.
        string firstId, secondId;
        using (var session = Store.OpenAsyncSession())
        {
            var first = new TestUser { Email = "first@example.com", UserName = "dup" };
            var second = new TestUser { Email = "second@example.com", UserName = "dup" };
            await session.StoreAsync(first);
            await session.StoreAsync(second);
            await session.SaveChangesAsync();
            (firstId, secondId) = (first.Id!, second.Id!);
        }

        foreach (var (email, id) in new[] { ("first@example.com", firstId), ("second@example.com", secondId) })
        {
            await Store.Operations.SendAsync(
                new Raven.Client.Documents.Operations.CompareExchange.PutCompareExchangeValueOperation<string>(
                    "emails/" + email, id, 0));
        }

        await Store.Operations.SendAsync(
            new Raven.Client.Documents.Operations.CompareExchange.PutCompareExchangeValueOperation<string>(
                "usernames/dup", firstId, 0));

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var second = (await store.FindByIdAsync(secondId, CancellationToken.None))!;
            second.AccessFailedCount = 1;

            var result = await store.UpdateAsync(second, CancellationToken.None);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal(1, (await LoadFresh(secondId))!.AccessFailedCount);
        Assert.Equal(firstId, await UserNameReservationFor("dup"));
    }

    [Fact]
    public async Task ChangeEmail_WhenFollowingUserNameIsTaken_ReturnsDuplicateUserNameAndChangesNothing()
    {
        // Alice's user name equals her email, so it follows an email change. Carol already uses the new
        // address as her user name (but not as her email).
        var aliceId = await CreateUserAsync("alice@example.com");
        var carolId = await CreateUserAsync("carol@example.com", userName: "new@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var alice = (await users.FindByIdAsync(aliceId))!;

            var result = await users.SetEmailAsync(alice, "new@example.com");

            Assert.False(result.Succeeded);
            Assert.Contains(result.Errors, e => e.Code == "DuplicateUserName");
            Assert.Equal("alice@example.com", alice.UserName);
        }

        var stored = await LoadFresh(aliceId);
        Assert.Equal("alice@example.com", stored!.Email);
        Assert.Equal("alice@example.com", stored.UserName);
        Assert.Equal(aliceId, await ReservationFor("alice@example.com"));
        Assert.Null(await ReservationFor("new@example.com"));
        Assert.Equal(carolId, await UserNameReservationFor("new@example.com"));
    }
}
