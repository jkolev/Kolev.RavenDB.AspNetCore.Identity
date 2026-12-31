using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Raven.Client.Documents.Operations.Indexes;

namespace Kolev.RavenDB.AspNetCore.Identity.Tests;

/// <summary>Index-backed lookups while the index still holds values a user no longer has.</summary>
public class StaleIndexTests : IdentityTestBase
{
    protected override bool UseRoles => true;

    /// <summary>Runs <paramref name="change"/> with indexing paused, so the index keeps the old values.</summary>
    private async Task WithIndexingPausedAsync(Func<Task> change)
    {
        await Store.Maintenance.SendAsync(new StopIndexingOperation());
        try
        {
            await change();
        }
        finally
        {
            await Store.Maintenance.SendAsync(new StartIndexingOperation());
        }
    }

    [Fact]
    public async Task FindByName_OldNameWhileIndexIsStale_ReturnsNull()
    {
        var id = await CreateUserAsync("bob@example.com", userName: "bob");

        // Build the users-by-name auto-index through the fallback path, and let it catch up.
        await using (var scope = NewScope())
        {
            Assert.Null(await Users(scope).FindByNameAsync("NOBODY"));
        }

        WaitForIndexing(Store);

        await WithIndexingPausedAsync(async () =>
        {
            await using (var scope = NewScope())
            {
                var users = Users(scope);
                Assert.True((await users.SetUserNameAsync((await users.FindByIdAsync(id))!, "robert")).Succeeded);
            }

            await using (var scope = NewScope())
            {
                Assert.Null(await Users(scope).FindByNameAsync("BOB"));
            }
        });
    }

    [Fact]
    public async Task GetUsersInRole_UserLeftRoleWhileIndexIsStale_IsNotReturned()
    {
        await using (var scope = NewScope())
        {
            Assert.True((await scope.ServiceProvider.GetRequiredService<RoleManager<TestRole>>()
                .CreateAsync(new TestRole { Name = "Admin" })).Succeeded);
        }

        var id = await CreateUserAsync("alice@example.com");
        await using (var scope = NewScope())
        {
            var users = Users(scope);
            Assert.True((await users.AddToRoleAsync((await users.FindByIdAsync(id))!, "Admin")).Succeeded);
            await users.GetUsersInRoleAsync("ADMIN");
        }

        WaitForIndexing(Store);

        await WithIndexingPausedAsync(async () =>
        {
            await using (var scope = NewScope())
            {
                var users = Users(scope);
                Assert.True((await users.RemoveFromRoleAsync((await users.FindByIdAsync(id))!, "Admin")).Succeeded);
            }

            await using (var scope = NewScope())
            {
                Assert.Empty(await Users(scope).GetUsersInRoleAsync("ADMIN"));
            }
        });
    }
}
