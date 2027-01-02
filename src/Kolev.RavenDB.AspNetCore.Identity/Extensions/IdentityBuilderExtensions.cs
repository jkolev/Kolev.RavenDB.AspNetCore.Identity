using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Kolev.RavenDB.AspNetCore.Identity.Infrastructure;
using Kolev.RavenDB.AspNetCore.Identity.Models;
using Kolev.RavenDB.AspNetCore.Identity.Stores;

namespace Kolev.RavenDB.AspNetCore.Identity.Extensions;

/// <summary>
/// Extends <see cref="IdentityBuilder"/> so that RavenDB services can be registered through it.
/// </summary>
public static class IdentityBuilderExtensions
{
    /// <summary>
    /// Registers RavenDB user and role stores, including user role membership.
    /// Configure ID generation conventions directly on DocumentStore.Conventions before calling Initialize().
    /// </summary>
    /// <remarks>
    /// With <c>AddIdentityCore</c>, also call <c>AddRoles&lt;TRole&gt;()</c> to get a <see cref="RoleManager{TRole}"/>
    /// and role claims at sign-in. <c>AddIdentity&lt;TUser, TRole&gt;</c> does that already.
    /// </remarks>
    /// <typeparam name="TUser">The type of the user.</typeparam>
    /// <typeparam name="TRole">The type of the role.</typeparam>
    /// <param name="builder">The builder.</param>
    /// <param name="configure">Options configuration callback for identity integration.</param>
    /// <returns>The builder.</returns>
    public static IdentityBuilder AddRavenDbIdentityStores<TUser, TRole>(
        this IdentityBuilder builder,
        Action<RavenDbIdentityOptions>? configure = null)
        where TUser : RavenIdentityUser, new()
        where TRole : RavenIdentityRole, new()
    {
        var options = new RavenDbIdentityOptions();
        configure?.Invoke(options);

        builder.Services.Configure<RavenDbIdentityOptions>(opts =>
        {
#pragma warning disable CS0618 // Kept so existing configuration still binds.
            opts.UseStaticIndexes = options.UseStaticIndexes;
            opts.AutoSaveChanges = options.AutoSaveChanges;
#pragma warning restore CS0618
        });

        builder.Services.AddScoped<IUserStore<TUser>, RavenUserStore<TUser, TRole>>();
        builder.Services.AddScoped<IRoleStore<TRole>, RavenRoleStore<TRole, TUser>>();

        return builder;
    }

    /// <summary>
    /// Registers RavenDB user store only (without role store).
    /// Configure ID generation conventions directly on DocumentStore.Conventions before calling Initialize().
    /// </summary>
    /// <remarks>Users have no roles: <see cref="UserManager{TUser}.SupportsUserRole"/> is false.</remarks>
    /// <typeparam name="TUser">The type of the user.</typeparam>
    /// <param name="builder">The builder.</param>
    /// <param name="configure">Options configuration callback for identity integration.</param>
    /// <returns>The builder.</returns>
    public static IdentityBuilder AddRavenDbIdentityStores<TUser>(
        this IdentityBuilder builder,
        Action<RavenDbIdentityOptions>? configure = null)
        where TUser : RavenIdentityUser, new()
    {
        var options = new RavenDbIdentityOptions();
        configure?.Invoke(options);

        builder.Services.Configure<RavenDbIdentityOptions>(opts =>
        {
#pragma warning disable CS0618 // Kept so existing configuration still binds.
            opts.UseStaticIndexes = options.UseStaticIndexes;
            opts.AutoSaveChanges = options.AutoSaveChanges;
#pragma warning restore CS0618
        });

        builder.Services.AddScoped<IUserStore<TUser>, RavenUserStore<TUser>>();

        return builder;
    }
}