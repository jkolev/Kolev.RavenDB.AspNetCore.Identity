using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents.Operations.CompareExchange;
using Raven.Client.ServerWide;
using Raven.Client.ServerWide.Operations;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

public class NonDefaultDatabaseTests : IdentityTestBase
{
    private async Task<string?> ReservationIn(string database, string key)
    {
        var result = await Store.Operations.ForDatabase(database)
            .SendAsync(new GetCompareExchangeValueOperation<string>(key));
        return result?.Value;
    }

    [Fact]
    public async Task AllOperations_UseTheRequestSessionsDatabase()
    {
        // Regression: compare/exchange calls used to mix the session's database and the store's default.
        var other = "other-" + Guid.NewGuid().ToString("N");
        await Store.Maintenance.Server.SendAsync(new CreateDatabaseOperation(new DatabaseRecord(other)));

        try
        {
            await using var services = BuildServices(other);
            string id;

            await using (var scope = services.CreateAsyncScope())
            {
                var user = new TestUser { Email = "alice@example.com", UserName = "alice" };
                var users = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
                Assert.True((await users.CreateAsync(user)).Succeeded);
                Assert.True((await users.AddLoginAsync(user, new UserLoginInfo("Google", "111", "Google"))).Succeeded);
                id = user.Id!;
            }

            Assert.Equal(id, await ReservationIn(other, "emails/alice@example.com"));
            Assert.Equal(id, await ReservationIn(other, "usernames/alice"));
            Assert.Null(await ReservationFor("alice@example.com"));
            Assert.Null(await UserNameReservationFor("alice"));
            Assert.Equal(0, await UserDocumentCount());

            await using (var scope = services.CreateAsyncScope())
            {
                var users = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
                Assert.Equal(id, (await users.FindByEmailAsync("ALICE@EXAMPLE.COM"))?.Id);
                Assert.Equal(id, (await users.FindByNameAsync("ALICE"))?.Id);
                Assert.Equal(id, (await users.FindByLoginAsync("Google", "111"))?.Id);

                Assert.True((await users.DeleteAsync((await users.FindByIdAsync(id))!)).Succeeded);
            }

            Assert.Null(await ReservationIn(other, "emails/alice@example.com"));
            Assert.Null(await ReservationIn(other, "usernames/alice"));
        }
        finally
        {
            await Store.Maintenance.Server.SendAsync(new DeleteDatabasesOperation(other, hardDelete: true));
        }
    }
}
