using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents;
using Raven.Client.Documents.Operations;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.Documents.Session;
using Raven.Embedded;
using Raven.TestDriver;
using Kolev.RavenDB.AspNetCore.Identity.Extensions;
using Kolev.RavenDB.AspNetCore.Identity.Models;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class TestUser : RavenIdentityUser
{
    public string? DisplayName { get; set; }
}

public class TestRole : RavenIdentityRole
{
    public string? Description { get; set; }
}

/// <summary>
/// A fresh embedded database per test, with Identity wired like an app: singleton store, scoped request session.
/// </summary>
public abstract class IdentityTestBase : RavenTestDriver
{
    protected IDocumentStore Store { get; }
    private readonly ServiceProvider _services;

    static IdentityTestBase()
    {
        // TestDriver 6.2+ throws without a license; the unlicensed (AGPL) server is enough for these tests.
        // To use one, set RAVEN_License or RAVEN_LicensePath.
        // https://docs.ravendb.net/6.2/migration/embedded/testdriver-breaking-changes
        ConfigureServer(new TestServerOptions
        {
            Licensing = new ServerOptions.LicensingOptions
            {
                ThrowOnInvalidOrMissingLicense = false
            }
        });
    }

    protected IdentityTestBase()
    {
        Store = GetDocumentStore();
        _services = BuildServices(Store.Database);
    }

    /// <summary>Identity services whose request sessions open on <paramref name="database"/>.</summary>
    protected ServiceProvider BuildServices(string database)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        // Identity cookies, so SignInManager can run the two-factor sign-in flow.
        services.AddAuthentication(IdentityConstants.ApplicationScheme).AddIdentityCookies();
        services.AddSingleton(Store);
        services.AddScoped(sp => sp.GetRequiredService<IDocumentStore>().OpenAsyncSession(database));
        var identity = services
            .AddIdentityCore<TestUser>(o => o.User.RequireUniqueEmail = true)
            .AddSignInManager()
            .AddTokenProvider<AuthenticatorTokenProvider<TestUser>>(TokenOptions.DefaultAuthenticatorProvider);
        if (UseRoles)
        {
            identity.AddRoles<TestRole>().AddRavenDbIdentityStores<TestUser, TestRole>();
        }
        else
        {
            identity.AddRavenDbIdentityStores<TestUser>();
        }

        return services.BuildServiceProvider();
    }

    /// <summary>Registers <see cref="TestRole"/> and the role stores. Read from the base constructor.</summary>
    protected virtual bool UseRoles => false;

    /// <summary>A new "request" with its own session.</summary>
    protected AsyncServiceScope NewScope() => _services.CreateAsyncScope();

    protected static UserManager<TestUser> Users(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();

    protected static IUserStore<TestUser> UserStore(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<IUserStore<TestUser>>();

    protected static IAsyncDocumentSession RequestSession(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<IAsyncDocumentSession>();

    /// <summary>Gives the scope an HTTP request carrying <paramref name="cookie"/>, as a browser would send it.</summary>
    protected static HttpContext HttpContextFor(AsyncServiceScope scope, string? cookie = null)
    {
        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("localhost");
        context.Request.Headers.Origin = "https://localhost";
        if (cookie != null)
        {
            context.Request.Headers.Cookie = cookie;
        }

        scope.ServiceProvider.GetRequiredService<IHttpContextAccessor>().HttpContext = context;
        return context;
    }

    /// <summary>The cookies the response set, as a request's Cookie header.</summary>
    protected static string CookiesSetBy(HttpContext context) =>
        string.Join("; ", context.Response.Headers.SetCookie.Select(c => c!.Split(';')[0]));

    protected async Task<string> CreateUserAsync(string email, string? userName = null, string? password = null)
    {
        await using var scope = NewScope();
        var user = new TestUser { Email = email, UserName = userName ?? email };
        var result = password == null
            ? await Users(scope).CreateAsync(user)
            : await Users(scope).CreateAsync(user, password);
        Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        return user.Id!;
    }

    protected async Task<string?> ReservationFor(string email)
    {
        var result = await Store.Operations.SendAsync(
            new GetCompareExchangeValueOperation<string>("emails/" + email.ToLowerInvariant()));
        return result?.Value;
    }

    protected async Task<string?> UserNameReservationFor(string userName)
    {
        var result = await Store.Operations.SendAsync(
            new GetCompareExchangeValueOperation<string>("usernames/" + userName.ToLowerInvariant()));
        return result?.Value;
    }

    protected async Task<long> UserDocumentCount()
    {
        var stats = await Store.Maintenance.SendAsync(new GetCollectionStatisticsOperation());
        return stats.Collections.TryGetValue(Store.Conventions.GetCollectionName(typeof(TestUser)), out var count)
            ? count
            : 0;
    }

    protected async Task<TestUser?> LoadFresh(string id)
    {
        using var session = Store.OpenAsyncSession();
        return await session.LoadAsync<TestUser>(id);
    }

    public override void Dispose()
    {
        _services.Dispose();
        base.Dispose();
    }
}
