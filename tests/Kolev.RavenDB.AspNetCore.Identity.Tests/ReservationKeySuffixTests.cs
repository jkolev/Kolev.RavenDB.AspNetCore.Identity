using Microsoft.AspNetCore.Identity;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>
/// RavenDB rejects compare/exchange keys ending in '/' or '|' in a cluster-wide transaction, so emails and user
/// names with those endings must fail validation instead of reaching the server.
/// </summary>
public class ReservationKeySuffixTests : IdentityTestBase
{
    [Theory]
    [InlineData("alice@example.com/")]
    [InlineData("alice@example.com|")]
    public async Task Create_WithAnEmailEndingInSlashOrPipe_ReturnsInvalidEmail(string email)
    {
        // Identity's default email check accepts these; the user name is a plain one.
        await using var scope = NewScope();
        var result = await Users(scope).CreateAsync(new TestUser { Email = email, UserName = "alice" });

        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.InvalidEmail));
        Assert.Equal(0, await UserDocumentCount());
    }

    [Theory]
    [InlineData("alice@example.com/")]
    [InlineData("alice@example.com|")]
    public async Task ChangeEmail_ToOneEndingInSlashOrPipe_ReturnsInvalidEmailAndKeepsTheOldOne(string email)
    {
        var id = await CreateUserAsync("alice@example.com", userName: "alice");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var result = await users.SetEmailAsync((await users.FindByIdAsync(id))!, email);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.InvalidEmail));
        }

        Assert.Equal("alice@example.com", (await LoadFresh(id))!.Email);
        Assert.Equal(id, await ReservationFor("alice@example.com"));
    }

    [Theory]
    [InlineData("bob/")]
    [InlineData("bob|")]
    public async Task Create_WithAUserNameEndingInSlashOrPipe_ReturnsInvalidUserName(string userName)
    {
        // Straight to the store, as for an app that allows '/' or '|' in user names.
        await using var scope = NewScope();
        var result = await UserStore(scope).CreateAsync(
            new TestUser { Email = "bob@example.com", UserName = userName }, CancellationToken.None);

        Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.InvalidUserName));
        Assert.Equal(0, await UserDocumentCount());
    }

    [Theory]
    [InlineData("bob/")]
    [InlineData("bob|")]
    public async Task Rename_ToAUserNameEndingInSlashOrPipe_ReturnsInvalidUserNameAndKeepsTheOldOne(string userName)
    {
        var id = await CreateUserAsync("bob@example.com", userName: "bob");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var user = (await store.FindByIdAsync(id, CancellationToken.None))!;
            user.UserName = userName;
            var result = await store.UpdateAsync(user, CancellationToken.None);
            Assert.Contains(result.Errors, e => e.Code == nameof(IdentityErrorDescriber.InvalidUserName));
        }

        Assert.Equal("bob", (await LoadFresh(id))!.UserName);
        Assert.Equal(id, await UserNameReservationFor("bob"));
    }

    [Fact]
    public async Task LegacyUserWithAUserNameEndingInSlash_CanStillBeUpdated()
    {
        // Saved outside the store, so it has no user name reservation and one can't be created for it.
        string id;
        using (var session = Store.OpenAsyncSession())
        {
            var legacy = new TestUser { Email = "legacy@example.com", UserName = "legacy/" };
            await session.StoreAsync(legacy);
            await session.SaveChangesAsync();
            id = legacy.Id!;
        }

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var user = (await store.FindByIdAsync(id, CancellationToken.None))!;
            user.DisplayName = "Legacy";
            var result = await store.UpdateAsync(user, CancellationToken.None);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal("Legacy", (await LoadFresh(id))!.DisplayName);
    }

    private async Task<string> StoreLegacyUserAsync(string email, string userName)
    {
        // Saved outside the store, as before these values were rejected.
        using var session = Store.OpenAsyncSession();
        var legacy = new TestUser { Email = email, UserName = userName };
        await session.StoreAsync(legacy);
        await session.SaveChangesAsync();
        return legacy.Id!;
    }

    [Theory]
    [InlineData("legacy@example.com", "legacy/")]
    [InlineData("legacy@example.com/", "legacy")]
    [InlineData("legacy@example.com|", "legacy|")]
    public async Task LegacyUserWithAValueEndingInSlashOrPipe_CanBeDeleted(string email, string userName)
    {
        // Reading such keys in a cluster-wide session works; only writing them is rejected.
        var id = await StoreLegacyUserAsync(email, userName);

        await using var scope = NewScope();
        var store = UserStore(scope);
        var result = await store.DeleteAsync((await store.FindByIdAsync(id, CancellationToken.None))!,
            CancellationToken.None);

        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        Assert.Null(await LoadFresh(id));
    }

    [Fact]
    public async Task LegacyUserWithAUserNameEndingInSlash_CanBeRenamed()
    {
        var id = await StoreLegacyUserAsync("legacy@example.com", "legacy/");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var user = (await store.FindByIdAsync(id, CancellationToken.None))!;
            user.UserName = "legacy";
            var result = await store.UpdateAsync(user, CancellationToken.None);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal(id, await UserNameReservationFor("legacy"));
    }

    [Fact]
    public async Task LegacyUserWithAnEmailEndingInSlash_CanChangeIt()
    {
        var id = await StoreLegacyUserAsync("legacy@example.com/", "legacy");

        await using (var scope = NewScope())
        {
            var store = UserStore(scope);
            var user = (await store.FindByIdAsync(id, CancellationToken.None))!;
            user.Email = "legacy@example.com";
            var result = await store.UpdateAsync(user, CancellationToken.None);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        Assert.Equal(id, await ReservationFor("legacy@example.com"));
    }

    [Fact]
    public async Task SlashOrPipeInsideAnEmailOrUserName_IsStillAllowed()
    {
        await using var scope = NewScope();
        var result = await UserStore(scope).CreateAsync(
            new TestUser { Email = "a/b|c@example.com", UserName = "a/b|c" }, CancellationToken.None);

        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
    }
}
