using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class SignInTests : IdentityTestBase
{
    private const string Password = "Passw0rd!";

    private static SignInManager<TestUser> SignIn(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<SignInManager<TestUser>>();

    /// <summary>Signs in by email, as the example app does, in its own request.</summary>
    private async Task<SignInResult> CheckPasswordAsync(string email, string password)
    {
        await using var scope = NewScope();
        var user = await Users(scope).FindByNameAsync(email);
        Assert.NotNull(user);
        return await SignIn(scope).CheckPasswordSignInAsync(user, password, lockoutOnFailure: true);
    }

    [Fact]
    public async Task CorrectPassword_Succeeds()
    {
        await CreateUserAsync("alice@example.com", password: Password);

        Assert.True((await CheckPasswordAsync("alice@example.com", Password)).Succeeded);
    }

    [Fact]
    public async Task FailedAttempts_LockOutTheAccount_AndArePersisted()
    {
        var id = await CreateUserAsync("alice@example.com", password: Password);

        // Default MaxFailedAccessAttempts is 5; each failure is a separate request and a separate UpdateAsync.
        for (var i = 1; i < 5; i++)
        {
            var failed = await CheckPasswordAsync("alice@example.com", "wrong");
            Assert.False(failed.Succeeded);
            Assert.False(failed.IsLockedOut);
            Assert.Equal(i, (await LoadFresh(id))!.AccessFailedCount);
        }

        Assert.True((await CheckPasswordAsync("alice@example.com", "wrong")).IsLockedOut);

        var stored = await LoadFresh(id);
        Assert.True(stored!.LockoutEnd > DateTimeOffset.UtcNow);
        Assert.Equal(0, stored.AccessFailedCount);

        // Even the right password is refused while locked out.
        Assert.True((await CheckPasswordAsync("alice@example.com", Password)).IsLockedOut);
    }

    [Fact]
    public async Task SuccessfulSignIn_ResetsFailedAttempts()
    {
        var id = await CreateUserAsync("alice@example.com", password: Password);
        await CheckPasswordAsync("alice@example.com", "wrong");
        await CheckPasswordAsync("alice@example.com", "wrong");
        Assert.Equal(2, (await LoadFresh(id))!.AccessFailedCount);

        Assert.True((await CheckPasswordAsync("alice@example.com", Password)).Succeeded);

        Assert.Equal(0, (await LoadFresh(id))!.AccessFailedCount);
    }

    [Fact]
    public async Task SeveralUpdatesInOneRequest_AllSucceed()
    {
        // Each UpdateAsync must leave the instance's ConcurrencyStamp matching what it saved.
        var id = await CreateUserAsync("alice@example.com", password: Password);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = (await users.FindByIdAsync(id))!;

            Assert.True((await users.AccessFailedAsync(user)).Succeeded);
            Assert.True((await users.AccessFailedAsync(user)).Succeeded);
            Assert.True((await users.SetPhoneNumberAsync(user, "123")).Succeeded);
            Assert.True((await users.UpdateSecurityStampAsync(user)).Succeeded);

            // The app's save-changes middleware.
            await RequestSession(scope).SaveChangesAsync();
        }

        var stored = await LoadFresh(id);
        Assert.Equal(2, stored!.AccessFailedCount);
        Assert.Equal("123", stored.PhoneNumber);
    }
}
