using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class AuthenticationTokenTests : IdentityTestBase
{
    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    private async Task SetTokenAsync(string userId, string provider, string name, string? value)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        AssertSucceeded(await users.SetAuthenticationTokenAsync((await users.FindByIdAsync(userId))!, provider, name,
            value));
    }

    private async Task<string?> GetTokenAsync(string userId, string provider, string name)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        return await users.GetAuthenticationTokenAsync((await users.FindByIdAsync(userId))!, provider, name);
    }

    [Fact]
    public async Task SetToken_IsSaved_AndReadBackByProviderAndName()
    {
        var id = await CreateUserAsync("alice@example.com");

        await SetTokenAsync(id, "Google", "access_token", "google-access");
        await SetTokenAsync(id, "Google", "refresh_token", "google-refresh");
        await SetTokenAsync(id, "GitHub", "access_token", "github-access");

        Assert.Equal("google-access", await GetTokenAsync(id, "Google", "access_token"));
        Assert.Equal("google-refresh", await GetTokenAsync(id, "Google", "refresh_token"));
        Assert.Equal("github-access", await GetTokenAsync(id, "GitHub", "access_token"));
        Assert.Null(await GetTokenAsync(id, "Microsoft", "access_token"));

        var stored = (await LoadFresh(id))!.Tokens;
        Assert.Equal(3, stored.Count);
        Assert.All(stored, t => Assert.Equal(id, t.UserId));
    }

    [Fact]
    public async Task SetToken_Again_ReplacesTheValueInsteadOfAddingAToken()
    {
        var id = await CreateUserAsync("alice@example.com");

        await SetTokenAsync(id, "Google", "access_token", "first");
        await SetTokenAsync(id, "Google", "access_token", "second");

        Assert.Equal("second", await GetTokenAsync(id, "Google", "access_token"));
        Assert.Single((await LoadFresh(id))!.Tokens);
    }

    [Fact]
    public async Task ProviderAndName_AreCaseSensitive()
    {
        var id = await CreateUserAsync("alice@example.com");

        await SetTokenAsync(id, "Google", "access_token", "exact");

        Assert.Null(await GetTokenAsync(id, "google", "access_token"));
        Assert.Null(await GetTokenAsync(id, "Google", "ACCESS_TOKEN"));
    }

    [Fact]
    public async Task SetToken_ToNull_KeepsTheTokenWithANullValue()
    {
        var id = await CreateUserAsync("alice@example.com");

        await SetTokenAsync(id, "Google", "access_token", "value");
        await SetTokenAsync(id, "Google", "access_token", null);

        Assert.Null(await GetTokenAsync(id, "Google", "access_token"));
        var token = Assert.Single((await LoadFresh(id))!.Tokens);
        Assert.Null(token.Value);
    }

    [Fact]
    public async Task RemoveToken_RemovesOnlyThatToken()
    {
        var id = await CreateUserAsync("alice@example.com");
        await SetTokenAsync(id, "Google", "access_token", "access");
        await SetTokenAsync(id, "Google", "refresh_token", "refresh");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.RemoveAuthenticationTokenAsync((await users.FindByIdAsync(id))!, "Google",
                "access_token"));
        }

        Assert.Null(await GetTokenAsync(id, "Google", "access_token"));
        Assert.Equal("refresh", await GetTokenAsync(id, "Google", "refresh_token"));

        // Removing a token that isn't there succeeds and changes nothing.
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.RemoveAuthenticationTokenAsync((await users.FindByIdAsync(id))!, "Google",
                "id_token"));
        }

        Assert.Single((await LoadFresh(id))!.Tokens);
    }

    [Fact]
    public async Task SetToken_OnAStaleCopy_ReturnsConcurrencyFailureAndKeepsTheNewerValue()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using var staleScope = NewScope();
        var staleUsers = Users(staleScope);
        var stale = (await staleUsers.FindByIdAsync(id))!;

        await SetTokenAsync(id, "Google", "access_token", "newer");

        var result = await staleUsers.SetAuthenticationTokenAsync(stale, "Google", "access_token", "older");

        Assert.Contains(result.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Equal("newer", await GetTokenAsync(id, "Google", "access_token"));
    }

    [Fact]
    public async Task ExternalSignIn_SavesTheProvidersTokens()
    {
        var id = await CreateUserAsync("alice@example.com");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.AddLoginAsync((await users.FindByIdAsync(id))!,
                new UserLoginInfo("Google", "google-key", "Google")));
        }

        // What SignInManager does after an external sign-in with SaveTokens on.
        await using (var scope = NewScope())
        {
            var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "google-key")],
                "Google"));
            var info = new ExternalLoginInfo(principal, "Google", "google-key", "Google")
            {
                AuthenticationTokens =
                [
                    new AuthenticationToken { Name = "access_token", Value = "access" },
                    new AuthenticationToken { Name = "refresh_token", Value = "refresh" }
                ]
            };
            var signIn = scope.ServiceProvider.GetRequiredService<SignInManager<TestUser>>();
            AssertSucceeded(await signIn.UpdateExternalAuthenticationTokensAsync(info));
        }

        Assert.Equal("access", await GetTokenAsync(id, "Google", "access_token"));
        Assert.Equal("refresh", await GetTokenAsync(id, "Google", "refresh_token"));
    }
}
