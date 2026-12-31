using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class TwoFactorTests : IdentityTestBase
{
    private const string Password = "Passw0rd!";

    private static void AssertSucceeded(IdentityResult result) =>
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));

    /// <summary>Creates a user with a password and an authenticator key, and returns the user's ID and key.</summary>
    private async Task<(string Id, string Key)> CreateUserWithAuthenticatorAsync(string email)
    {
        var id = await CreateUserAsync(email, password: Password);
        await using var scope = NewScope();
        var users = Users(scope);
        var user = (await users.FindByIdAsync(id))!;
        AssertSucceeded(await users.ResetAuthenticatorKeyAsync(user));
        return (id, (await users.GetAuthenticatorKeyAsync(user))!);
    }

    private async Task<IEnumerable<string>> GenerateRecoveryCodesAsync(string id, int count = 10)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        return (await users.GenerateNewTwoFactorRecoveryCodesAsync((await users.FindByIdAsync(id))!, count))!;
    }

    private async Task<IdentityResult> RedeemAsync(string id, string code)
    {
        await using var scope = NewScope();
        var users = Users(scope);
        return await users.RedeemTwoFactorRecoveryCodeAsync((await users.FindByIdAsync(id))!, code);
    }

    [Fact]
    public async Task UserManager_ReportsTwoFactorSupport()
    {
        await using var scope = NewScope();
        var users = Users(scope);
        Assert.True(users.SupportsUserTwoFactor);
        Assert.True(users.SupportsUserAuthenticatorKey);
        Assert.True(users.SupportsUserTwoFactorRecoveryCodes);
    }

    [Fact]
    public async Task SetTwoFactorEnabled_IsSaved()
    {
        var id = await CreateUserAsync("alice@example.com");

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.SetTwoFactorEnabledAsync((await users.FindByIdAsync(id))!, true));
        }

        Assert.True((await LoadFresh(id))!.TwoFactorEnabled);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.True(await users.GetTwoFactorEnabledAsync((await users.FindByIdAsync(id))!));
        }
    }

    [Fact]
    public async Task ResetAuthenticatorKey_IsSaved_AndVerifiesCodesFromAnAuthenticatorApp()
    {
        var id = await CreateUserAsync("alice@example.com");
        var stampBefore = (await LoadFresh(id))!.SecurityStamp;

        string key;
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = (await users.FindByIdAsync(id))!;
            AssertSucceeded(await users.ResetAuthenticatorKeyAsync(user));
            key = (await users.GetAuthenticatorKeyAsync(user))!;
        }

        Assert.False(string.IsNullOrEmpty(key));

        var stored = (await LoadFresh(id))!;
        Assert.Equal(key, stored.TwoFactorAuthenticatorKey);
        Assert.NotEqual(stampBefore, stored.SecurityStamp);

        await using (var scope = NewScope())
        {
            var users = Users(scope);
            var user = (await users.FindByIdAsync(id))!;
            Assert.Contains(TokenOptions.DefaultAuthenticatorProvider, await users.GetValidTwoFactorProvidersAsync(user));
            Assert.True(await users.VerifyTwoFactorTokenAsync(user, TokenOptions.DefaultAuthenticatorProvider,
                Totp.Code(key)));
            Assert.False(await users.VerifyTwoFactorTokenAsync(user, TokenOptions.DefaultAuthenticatorProvider,
                Totp.Code(key, DateTimeOffset.UtcNow.AddHours(-1))));
        }
    }

    [Fact]
    public async Task RecoveryCodes_AreSaved_AndEachCanBeRedeemedOnce()
    {
        var id = await CreateUserAsync("alice@example.com");
        var codes = (await GenerateRecoveryCodesAsync(id)).ToList();

        Assert.Equal(10, codes.Distinct().Count());
        Assert.Equal(codes, (await LoadFresh(id))!.TwoFactorRecoveryCodes);

        AssertSucceeded(await RedeemAsync(id, codes[3]));
        Assert.False((await RedeemAsync(id, codes[3])).Succeeded);
        Assert.False((await RedeemAsync(id, "NOTACODE")).Succeeded);

        await using var scope = NewScope();
        var users = Users(scope);
        Assert.Equal(9, await users.CountRecoveryCodesAsync((await users.FindByIdAsync(id))!));
        Assert.DoesNotContain(codes[3], (await LoadFresh(id))!.TwoFactorRecoveryCodes);
    }

    [Fact]
    public async Task GeneratingNewRecoveryCodes_InvalidatesTheOldOnes()
    {
        var id = await CreateUserAsync("alice@example.com");
        var oldCodes = (await GenerateRecoveryCodesAsync(id)).ToList();
        var newCodes = (await GenerateRecoveryCodesAsync(id, 5)).ToList();

        Assert.False((await RedeemAsync(id, oldCodes[0])).Succeeded);
        AssertSucceeded(await RedeemAsync(id, newCodes[0]));
        Assert.Equal(newCodes.Skip(1), (await LoadFresh(id))!.TwoFactorRecoveryCodes);
    }

    [Fact]
    public async Task RedeemingTheSameCodeFromTwoRequests_SucceedsOnlyOnce()
    {
        var id = await CreateUserAsync("alice@example.com");
        var code = (await GenerateRecoveryCodesAsync(id)).First();

        // Both requests load the user before either saves.
        await using var first = NewScope();
        await using var second = NewScope();
        var firstUser = (await Users(first).FindByIdAsync(id))!;
        var secondUser = (await Users(second).FindByIdAsync(id))!;

        var firstResult = await Users(first).RedeemTwoFactorRecoveryCodeAsync(firstUser, code);
        var secondResult = await Users(second).RedeemTwoFactorRecoveryCodeAsync(secondUser, code);

        AssertSucceeded(firstResult);
        Assert.Contains(secondResult.Errors, e => e.Code == "ConcurrencyFailure");
        Assert.Equal(9, (await LoadFresh(id))!.TwoFactorRecoveryCodes.Count);
    }

    [Fact]
    public async Task SignIn_WithTwoFactorEnabled_RequiresAndAcceptsAnAuthenticatorCode()
    {
        var (id, key) = await CreateUserWithAuthenticatorAsync("alice@example.com");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.SetTwoFactorEnabledAsync((await users.FindByIdAsync(id))!, true));
        }

        // First request: the password is right, so SignInManager asks for a second factor and sets its cookie.
        string twoFactorCookie;
        await using (var scope = NewScope())
        {
            var context = HttpContextFor(scope);
            var result = await SignIn(scope).PasswordSignInAsync("alice@example.com", Password, false, false);
            Assert.True(result.RequiresTwoFactor);
            twoFactorCookie = CookiesSetBy(context);
        }

        // Second request: a wrong code fails, the authenticator app's current code signs the user in.
        await using (var scope = NewScope())
        {
            HttpContextFor(scope, twoFactorCookie);
            var signIn = SignIn(scope);
            Assert.False((await signIn.TwoFactorAuthenticatorSignInAsync("000000x", false, false)).Succeeded);
            Assert.True((await signIn.TwoFactorAuthenticatorSignInAsync(Totp.Code(key), false, false)).Succeeded);
        }
    }

    [Fact]
    public async Task SignIn_WithARecoveryCode_SucceedsOnceAndUsesTheCodeUp()
    {
        var (id, _) = await CreateUserWithAuthenticatorAsync("alice@example.com");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            AssertSucceeded(await users.SetTwoFactorEnabledAsync((await users.FindByIdAsync(id))!, true));
        }

        var code = (await GenerateRecoveryCodesAsync(id)).First();

        async Task<Microsoft.AspNetCore.Identity.SignInResult> SignInWithRecoveryCodeAsync()
        {
            string cookie;
            await using (var scope = NewScope())
            {
                var context = HttpContextFor(scope);
                Assert.True((await SignIn(scope).PasswordSignInAsync("alice@example.com", Password, false, false))
                    .RequiresTwoFactor);
                cookie = CookiesSetBy(context);
            }

            await using (var scope = NewScope())
            {
                HttpContextFor(scope, cookie);
                return await SignIn(scope).TwoFactorRecoveryCodeSignInAsync(code);
            }
        }

        Assert.True((await SignInWithRecoveryCodeAsync()).Succeeded);
        Assert.False((await SignInWithRecoveryCodeAsync()).Succeeded);
        Assert.DoesNotContain(code, (await LoadFresh(id))!.TwoFactorRecoveryCodes);
    }

    private static SignInManager<TestUser> SignIn(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<SignInManager<TestUser>>();

    /// <summary>Gives the scope an HTTP request carrying <paramref name="cookie"/>, as a browser would send it.</summary>
    private static HttpContext HttpContextFor(AsyncServiceScope scope, string? cookie = null)
    {
        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("localhost");
        if (cookie != null)
        {
            context.Request.Headers.Cookie = cookie;
        }

        scope.ServiceProvider.GetRequiredService<IHttpContextAccessor>().HttpContext = context;
        return context;
    }

    /// <summary>The cookies the response set, as a request's Cookie header.</summary>
    private static string CookiesSetBy(HttpContext context) =>
        string.Join("; ", context.Response.Headers.SetCookie.Select(c => c!.Split(';')[0]));

    /// <summary>What an authenticator app shows: RFC 6238 TOTP with SHA-1, 30-second steps and 6 digits.</summary>
    private static class Totp
    {
        public static string Code(string base32Key, DateTimeOffset? at = null)
        {
            var step = (at ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() / 30;
            Span<byte> counter = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(counter, step);

            var hash = HMACSHA1.HashData(FromBase32(base32Key), counter);
            var offset = hash[^1] & 0x0F;
            var value = (BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset)) & 0x7FFFFFFF) % 1_000_000;
            return value.ToString("D6");
        }

        private static byte[] FromBase32(string input)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            var bytes = new List<byte>();
            int buffer = 0, bits = 0;
            foreach (var c in input.TrimEnd('=').ToUpperInvariant())
            {
                buffer = (buffer << 5) | alphabet.IndexOf(c);
                bits += 5;
                if (bits >= 8)
                {
                    bytes.Add((byte)(buffer >> (bits - 8)));
                    bits -= 8;
                }
            }

            return bytes.ToArray();
        }
    }
}
