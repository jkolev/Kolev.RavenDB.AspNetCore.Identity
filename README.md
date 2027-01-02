# Kolev.RavenDB.AspNetCore.Identity

[![CI](https://github.com/jkolev/Kolev.RavenDB.AspNetCore.Identity/actions/workflows/ci.yml/badge.svg)](https://github.com/jkolev/Kolev.RavenDB.AspNetCore.Identity/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

ASP.NET Core Identity stores for [RavenDB](https://ravendb.net). Use `UserManager` and `SignInManager` with users stored as RavenDB documents.

Email addresses, user names and external logins are kept unique across the cluster with compare/exchange reservations. Each reservation is saved in the same cluster-wide transaction as the user document, so a failure never leaves a stray reservation behind.

> **Status: pre-release (0.x).** The stores implement every ASP.NET Core Identity store interface: password, email, lockout, external login, claims, roles, two-factor authentication, authentication tokens, passkeys and the queryable user and role stores. See [Limitations](#limitations) for what depends on indexes.

## Features

- `RavenUserStore<TUser>` implements `IUserStore`, `IUserPasswordStore`, `IUserEmailStore`, `IUserLockoutStore`, `IUserLoginStore`, `IUserPhoneNumberStore`, `IUserSecurityStampStore`, `IUserClaimStore`, `IUserTwoFactorStore`, `IUserAuthenticatorKeyStore`, `IUserTwoFactorRecoveryCodeStore`, `IUserAuthenticationTokenStore`, `IUserPasskeyStore` and `IQueryableUserStore`.
- `RavenRoleStore<TRole, TUser>` implements `IRoleStore`, `IRoleClaimStore` and `IQueryableRoleStore`, and `RavenUserStore<TUser, TRole>` adds `IUserRoleStore` for role membership.
- Cluster-wide uniqueness for emails, user names, external logins and passkeys, saved atomically with the user.
- Lookups by email, user name, login and passkey read the reservation directly, so they never see a stale index.
- Optimistic concurrency through `ConcurrencyStamp`: a stale update or delete returns `ConcurrencyFailure`.
- Extend `RavenIdentityUser` with your own properties.
- Depends only on `Microsoft.Extensions.Identity.Core`, so it also works in worker services and console tools, not just ASP.NET Core apps.

## Requirements

- .NET 10
- RavenDB 7.x (tested with RavenDB.Client 7.2)

## Installation

The package isn't on NuGet yet. Until it is, reference the project from source:

```bash
git clone https://github.com/jkolev/Kolev.RavenDB.AspNetCore.Identity.git
dotnet add <your-project> reference Kolev.RavenDB.AspNetCore.Identity/src/Kolev.RavenDB.AspNetCore.Identity
```

## Getting started

Define your user type:

```csharp
using Kolev.RavenDB.AspNetCore.Identity.Models;

public class ApplicationUser : RavenIdentityUser
{
    public string? DisplayName { get; set; }
}
```

Register RavenDB and the stores:

```csharp
using Kolev.RavenDB.AspNetCore.Identity.Extensions;
using Raven.Client.Documents;
using Raven.Client.Documents.Session;

var store = new DocumentStore
{
    Urls = ["http://localhost:8080"],
    Database = "MyApp"
}.Initialize();

builder.Services.AddSingleton(store);
builder.Services.AddScoped<IAsyncDocumentSession>(_ => store.OpenAsyncSession());

builder.Services.AddIdentityCore<ApplicationUser>(options => options.User.RequireUniqueEmail = true)
    .AddRavenDbIdentityStores<ApplicationUser>()
    .AddSignInManager()
    .AddDefaultTokenProviders();
```

The store takes the scoped `IAsyncDocumentSession` for reads. Create, update and delete open their own short-lived cluster-wide session on the same database and commit immediately, so you don't need to call `SaveChangesAsync` for Identity changes.

See [`samples/BlazorServerExample`](samples/BlazorServerExample) for a complete Blazor app with registration, login and logout.

## How uniqueness works

| Value | Compare/exchange key |
| --- | --- |
| Email | `emails/{email-lowercase}` |
| User name | `usernames/{username-lowercase}` |
| External login | `logins/{sha256 of provider and key}` |
| Passkey | `passkeys/{sha256 of the credential ID}` |
| Concurrency stamp | `userstamps/{user-id-lowercase}` |
| Role name | `roles/{normalized-role-name-lowercase}` |
| Role concurrency stamp | `rolestamps/{role-id-lowercase}` |

Each reservation's value is the owning user's or role's ID; a `userstamps/` or `rolestamps/` value is the current `ConcurrencyStamp`. Login and passkey keys are hashed because provider keys and credential IDs are case-sensitive (credential IDs are binary) and compare/exchange keys aren't.

- **Create** stores the user and all of its reservations in one cluster-wide transaction. If a key is taken, the result is `DuplicateEmail`, `DuplicateUserName`, `LoginAlreadyAssociated` or `DuplicatePasskey`, and nothing is written. A user without an email address gets no email reservation. If you set the user's `Id` before creating it and that ID is taken, the result is `DuplicateUserId`; if it's taken only by the leftovers of a user removed outside the store, the error's description says so and points to the cleanup below. An email address or user name ending in `/` or `|` returns `InvalidEmail` or `InvalidUserName`, because RavenDB doesn't accept compare/exchange keys with those endings in a cluster-wide transaction. Identity's default email check accepts such addresses, so this can happen with default settings; `/` and `|` elsewhere in the value are fine. The same errors are returned for an email address or user name too long for its reservation key: RavenDB caps compare/exchange keys at 512 UTF-8 bytes, so with the `emails/` and `usernames/` prefixes that's 505 and 502 bytes. Identity's default validators set no length limit.
- **Update** checks `ConcurrencyStamp` and replaces the `userstamps/` value, moves reservations whose value changed, reserves added logins and passkeys and releases removed ones, all in one transaction. It also creates the email and user name reservations if they're missing, as for users saved outside the store; a missing reservation that another user already holds is logged and left alone, so it doesn't block unrelated updates. Changing the email address or user name to one ending in `/` or `|`, or to one too long for its key, fails the same way as on create. A failed update also stops the request session from tracking the user, so a later save of that session can't write the rejected change (see below). Changing the email doesn't change the user name, even if it was the old email: if your app uses the email as the user name, call `UserManager.SetUserNameAsync` as well, which validates the new name.
- **Delete** removes the user and its reservations together. If the save fails with an exception other than a conflict (a timeout or a dropped connection), the delete may have committed, so the request session stops tracking the user or role before the exception is rethrown.

Atomic document guards are turned off for these sessions, so your app can still save user documents through regular sessions. Reservations and the `userstamps/` value cover what the guards would protect: the transaction only commits if that value hasn't changed since it was read, so of two updates based on the same copy, the second fails with `ConcurrencyFailure`. Users saved before `userstamps/` values existed get one on their next update. Deleting such a user leaves a `userstamps/` value of `deleted`, so an update racing the delete fails instead of writing the user back; a new user with that ID takes the value over, and so does the first update of a user saved again under that ID outside the store (by a seeder, say); deleting such a user deletes the value, so an update racing the delete fails. Deleting a role always leaves a `rolestamps/` value of `deleted`, and it's never taken over (see [Roles](#roles)). Writes made through a regular session aren't checked against it, so a later update through the store, based on a copy loaded before that write, can overwrite it.

If your app saves the request session at the end of each request, don't save it after a failed `UserManager` or `RoleManager` call without reloading what you changed. When the store rejects an update it stops tracking the user or role, but a change rejected by Identity's validators (for example a duplicate email with `RequireUniqueEmail`) never reaches the store, and the modified object is still tracked, as it would be in EF Core's `DbContext`. Also don't load user or role documents as other classes on the request session: RavenDB can't then read them as users or roles in that session, so lookups through it throw.

If you delete or change users or roles outside the store (for example from an admin tool, through a regular session, or with `@expires`), their reservations stay behind. The store takes over a reservation when its owner no longer exists or no longer has that value, so those emails, user names, logins, passkeys and role names can be used again without any cleanup. It first makes sure the owner isn't just not visible yet (see the barrier below), and the claim is conditional on the reservation not changing meanwhile.

The ID and its `userstamps/` or `rolestamps/` value are not taken over, because other data may still refer to the ID. Creating a user or role with that ID returns `DuplicateUserId` or `DuplicateRoleId`, with a description that points to the cleanup. To release a user ID, retire a role ID (role IDs are never reused), and tidy up the leftover values:

- With the deleted user's or role's last known copy, call `UserManager.DeleteAsync` or `RoleManager.DeleteAsync`. When the document is already gone, the store releases the reservations that copy lists and that still point at its ID, unless the stamp value shows a newer user or role with that ID. For a role, it sets the `rolestamps/` value to `deleted` instead of releasing it, creating it if the role never had one. It returns `ConcurrencyFailure` and releases nothing if the document turns out to exist or the values change meanwhile.
- Without a copy, for example after `@expires` removed a user, call `RavenUserStore<TUser>.ReleaseReservationsOfRemovedUserAsync(userId)` or `RavenRoleStore<TRole, TUser>.ReleaseReservationsOfRemovedRoleAsync(roleId)` from a maintenance task. They check the document is gone (throwing `InvalidOperationException` if not), then scan the reservations for values pointing at that ID, so don't call them on every request. You can read a removed user's ID from its `emails/{email}` value.

  ```csharp
  var store = (RavenUserStore<ApplicationUser>)serviceProvider.GetRequiredService<IUserStore<ApplicationUser>>();
  await store.ReleaseReservationsOfRemovedUserAsync("ApplicationUsers/1-A");
  ```

  `ReleaseReservationsOfRemovedRoleAsync` also retires the role's ID and removes it from users. Values written after its existence check, by a user or role created again with that ID meanwhile, are left alone, and so are the new role's members.
- Or delete the `emails/`, `usernames/`, `logins/`, `passkeys/` and `userstamps/` values and the `roles/` values yourself, and set the role's `rolestamps/` value to `deleted`.

Before releasing or taking over anything because a document is missing or changed, the store commits a small cluster-wide transaction as a barrier, then checks again. Each node applies a cluster-wide transaction's documents in commit order, after its compare/exchange values, and answers only once they're applied; the client then sends that transaction's index with its later requests, so the check sees every document committed before the barrier. The barrier writes a short-lived `identity-barriers/{guid}` value and deletes it straight after.

If you set `@expires` on user documents, their emails and user names are reusable straight away; their IDs and stamp values stay until you release them as above.

Reservation keys don't name the user or role type, so two apps (or two user types) sharing a database share one set of emails, user names, logins, passkeys and role names. A reservation whose owner is a document of another collection counts as held: creating an `Employee` with a customer's email address returns `DuplicateEmail`, and neither type takes over the other's values. To keep them separate, use a database per type.

Lookups by email, user name, login and passkey also check the loaded user still has that value, so a reservation left stale by a change through a regular session never returns the wrong user.

## Roles

To use roles, register both types. With `AddIdentityCore`, also call `AddRoles` so you get a `RoleManager` and role claims at sign-in (`AddIdentity<TUser, TRole>` does this for you):

```csharp
builder.Services.AddIdentityCore<ApplicationUser>(options => options.User.RequireUniqueEmail = true)
    .AddRoles<RavenIdentityRole>()
    .AddRavenDbIdentityStores<ApplicationUser, RavenIdentityRole>()
    .AddSignInManager()
    .AddDefaultTokenProviders();
```

- **Role IDs are generated** by your RavenDB conventions, like user IDs (`RavenIdentityRoles/1-A` with the defaults). The name is kept unique by a `roles/` reservation whose value is the role's ID, so `FindByNameAsync` reads that reservation, loads the role, and returns it only if it still has that name (a role renamed outside the store isn't found by its old name). A role saved outside the store has no reservation until its first update through the store, so when the reservation is missing or stale, the lookup falls back to an index query on the name, which can miss a role saved moments ago. Role lookups read through a short-lived session rather than the request session: Identity looks up every role of a user when it signs them in, and a session allows only 30 requests by default. Roles returned by `RoleManager` therefore aren't tracked by the request session; save them with `RoleManager.UpdateAsync`.
- **Roles can be renamed:** `RoleManager.SetRoleNameAsync` followed by `UpdateAsync` moves the `roles/` reservation in the same transaction as the role, and members keep the role because membership refers to its ID. Names ending in `/` or `|` are rejected with `InvalidRoleName`, because RavenDB doesn't accept compare/exchange keys with those endings in a cluster-wide transaction, and so are names over 506 UTF-8 bytes, too long for their `roles/` key.
- **Membership lives on the user:** `RavenIdentityUser.Roles` holds role IDs and is saved with the user. `GetRolesAsync` loads those roles in one request and returns their display names, which role claims and `[Authorize(Roles = "Admin")]` compare exactly. `AddToRoleAsync` throws `InvalidOperationException` if the role doesn't exist.
- **Concurrency:** role create, update and delete run in cluster-wide transactions conditional on the `rolestamps/` value. A duplicate name returns `DuplicateRoleName` and a stale copy returns `ConcurrencyFailure`. If you set the role's `Id` before creating it and that ID is taken, including by a deleted role, the result is `DuplicateRoleId` (`RavenRoleStore<TRole, TUser>.DuplicateRoleIdCode`). Renaming is checked only when the name changes, so a role saved earlier with a name the store would now reject can still be updated. A role saved outside the store (for example seeded through a regular session) has no `rolestamps/` value; update and delete check its document's `ConcurrencyStamp` instead, and its first update creates the stamp value and the `roles/` reservation.
- **Role IDs are never reused:** deleting a role removes the role and its `roles/` reservation, and sets its `rolestamps/` value to `deleted`, all in one transaction. That value stays, so creating a role with that ID returns `DuplicateRoleId`, and an update based on a copy loaded before the delete returns `ConcurrencyFailure`. The name is free straight away, for a role with a new ID. This is what keeps membership safe: a user that still lists a deleted role's ID never gets another role through it, and `GetRolesAsync`, `IsInRoleAsync` and `GetUsersInRoleAsync` skip IDs whose role is gone. After the delete, the store also removes the ID from users, ignoring case like document IDs do, with one patch by query that waits up to `MembershipCleanupStaleTimeout` (30 seconds) for the users index. That step is best-effort: a failure is logged as a warning and the delete still returns `Success`, and a user saved later from a copy loaded before the delete can list the ID again. Either way the leftover ID grants nothing. Calling `DeleteAsync` on a role that's already gone releases its leftover name reservation, retires its ID and runs the cleanup again, unless a role with that ID exists again or its values changed meanwhile, in which case it returns `ConcurrencyFailure` and leaves members alone. A deleted role that comes back (restored from a revision or a backup, or saved again through a regular session) keeps its retired ID and grants nothing: `GetRolesAsync`, `IsInRoleAsync` and `FindByNameAsync` skip it, so it gives no one the role and can't be joined. Updating it returns `RoleIdRetired` (`RavenRoleStore<TRole, TUser>.RoleIdRetiredCode`); `FindByIdAsync` still finds it, and `DeleteAsync` with a current copy deletes it again. Checking for retired IDs costs `GetRolesAsync` one more request. To keep such a role, create it again under a new ID.
- **Remove roles through the store.** A role saved and removed outside the store, with no `DeleteAsync` or `ReleaseReservationsOfRemovedRoleAsync` call afterwards, never has its ID retired. A role created later with that exact ID (set by you, or from an ID convention) then applies to every user that still lists it. After removing a role outside the store, call one of the two.
- **Role claims** are stored on the role document (`RavenIdentityRole.Claims`, type and value only). `RoleManager.AddClaimAsync` and `RemoveClaimAsync` save the role, so they get the same concurrency check as any update, and the sign-in principal of every member includes them. As in EF Core Identity, adding a claim twice stores it twice, and removing a claim removes every claim with the same type and value.
- **Querying roles:** `RoleManager.Roles` is a RavenDB query on the request session. Enumerate it with the async helpers from `Raven.Client.Documents`, such as `ToListAsync`; calling `ToList()` throws `NotSupportedException` because the session is async. It's served by an auto index, so a role created or deleted moments ago may be missing or still listed. Page with `Skip` and `Take` if you have many roles.

  ```csharp
  using Raven.Client.Documents;

  var roles = await roleManager.Roles.OrderBy(r => r.Name).ToListAsync();
  ```

With `AddRavenDbIdentityStores<TUser>()` alone, users have no roles and `UserManager.SupportsUserRole` is `false`.

## Two-factor authentication

Two-factor authentication works with the standard Identity APIs and needs no extra setup beyond `AddDefaultTokenProviders()` (shown in [Getting started](#getting-started)), which registers the authenticator app, email and phone providers. For `SignInManager` to remember the first factor between requests, the app also needs the Identity cookies, which `AddIdentity` registers and `AddIdentityCore` apps add with `AddAuthentication(IdentityConstants.ApplicationScheme).AddIdentityCookies()`.

What's stored on the user document, all saved through `UpdateAsync` with its concurrency check:

- `TwoFactorEnabled`, set with `UserManager.SetTwoFactorEnabledAsync`.
- `TwoFactorAuthenticatorKey`, the authenticator app's shared key, set with `ResetAuthenticatorKeyAsync` (which also changes the security stamp). It's stored in plain text, because verifying a code needs it.
- `TwoFactorRecoveryCodes`, the unused recovery codes from `GenerateNewTwoFactorRecoveryCodesAsync`. Generating new codes replaces the old ones. Like EF Core Identity, codes are stored in plain text and compared exactly. Redeeming a code removes it, and if two requests redeem the same code at once, the second gets `ConcurrencyFailure`, so a code works only once.

The email and phone providers derive their codes from the security stamp, so they store nothing extra.

## Authentication tokens

Tokens set with `UserManager.SetAuthenticationTokenAsync` are stored in the user's `Tokens` list and saved through `UpdateAsync`, so a stale copy gets `ConcurrencyFailure`. A token is identified by its login provider and name, compared exactly. Setting it again replaces its value, and setting it to `null` keeps the token with a null value, as in EF Core Identity. With `SaveTokens` on, `SignInManager.UpdateExternalAuthenticationTokensAsync` stores an external provider's access and refresh tokens this way.

Token values are stored in plain text, as in EF Core Identity. If you keep long-lived refresh tokens, consider encrypting them before you set them, or protecting the database at rest.

## Passkeys

Passkeys (WebAuthn credentials, new in .NET 10) work with `SignInManager`'s passkey methods: `MakePasskeyCreationOptionsAsync` and `PerformPasskeyAttestationAsync` to register one, then `UserManager.AddOrUpdatePasskeyAsync` to save it, and `MakePasskeyRequestOptionsAsync` with `PasskeySignInAsync` to sign in.

- Passkeys are stored in the user's `Passkeys` list, with byte arrays as Base64, and saved through `UpdateAsync` with its concurrency check. Adding a passkey with a credential ID the user already has replaces it, which is how `SignInManager` saves the new signature counter after each sign-in.
- Each credential ID is reserved with a `passkeys/` key saved in the same transaction, so `FindByPasskeyIdAsync` never sees a stale index, and a credential ID can belong to only one user: saving it on a second user fails with `DuplicatePasskey` (`RavenUserStore<TUser>.DuplicatePasskeyCode`), as the WebAuthn spec asks. Removing a passkey or deleting the user releases the key.

## Querying users

`UserManager.Users` is a RavenDB query on the request session, like `RoleManager.Roles`. Enumerate it with the async helpers from `Raven.Client.Documents`, such as `ToListAsync`; calling `ToList()` throws `NotSupportedException` because the session is async. It's served by an auto index, so a user created, changed or deleted moments ago may be missing or out of date. Page with `Skip` and `Take`, because the server caps unpaged results.

```csharp
using Raven.Client.Documents;

var page = await userManager.Users.OrderBy(u => u.Email).Skip(0).Take(50).ToListAsync();
```

To look up one user, use `FindByEmailAsync`, `FindByNameAsync` or `FindByIdAsync` instead: they read the reservation or the document directly and never see a stale index.

## Document IDs

IDs come from your RavenDB conventions. The default HiLo IDs (`ApplicationUsers/1-A`) work well. To customize them, register a convention before initializing the store:

```csharp
store.Conventions.RegisterAsyncIdConvention<ApplicationUser>(
    (database, user) => Task.FromResult($"ApplicationUsers/{user.Email}"));
```

The store asks the conventions for the ID before saving, so an ID that already belongs to a document returns `DuplicateUserId` or `DuplicateRoleId` instead of overwriting it, whether you set it yourself or a custom convention produced it. Role IDs are never reused, so a convention that derives role IDs from names can't create a role again once one with that name was deleted. A convention that returns an ID ending in `/` or `|` makes the create throw `InvalidOperationException`.

Users and roles must be stored in the collection your conventions give `TUser` and `TRole` (by default, the plural of the class name). The stores treat a document of another collection as missing, so a user's ID passed as a role ID (or the reverse) is never found, updated or deleted. `UserManager.FindByIdAsync` with such an ID (say, from a link in an email) returns null without the request session tracking that document, so saving the session afterwards can't write it back in the user's shape. Queries such as `UserManager.Users` already read only that collection. A user the request session holds only as an include of another load (`Include(o => o.CustomerId)`) is found as usual.

For the same reason, creating or updating an instance of a subclass of `TUser` or `TRole` throws `InvalidOperationException` when the conventions put the subclass in its own collection (RavenDB's default: `AdminUser` goes to `AdminUsers`), where the store could never find it. Register the stores for the subclass instead, or map it to the base type's collection with `store.Conventions.FindCollectionName`.

If you set `Id` yourself before creating a user or role, it can't end in `/` or `|`: RavenDB reads those endings as a request to generate the ID, which a cluster-wide transaction doesn't allow. Its `userstamps/` or `rolestamps/` key must also fit RavenDB's 512-byte limit, so IDs can be up to 501 bytes. The store throws an `ArgumentException` for an ID that breaks either rule, before writing anything.

## Existing data

Users saved by earlier, hand-copied versions of this store keep working:

- Two-factor settings, authenticator keys and recovery codes are read from the same `TwoFactorEnabled`, `TwoFactorAuthenticatorKey` and `TwoFactorRecoveryCodes` properties.
- Users without email, user name or login reservations are found through an index query. Their reservations are created on their next update.
- Claims saved as serialized `System.Security.Claims.Claim` objects load into the new `RavenIdentityUserClaim` type.
- Null entries in `Claims`, `Logins`, `Passkeys`, `Tokens`, `TwoFactorRecoveryCodes` or `Roles` (from documents edited by hand, say) are dropped when the document is read, and the next update saves the list without them.
- A reservation with an empty value, left behind by an interrupted create in the old implementation, is treated as free: `FindByEmailAsync` returns no user, and the next create or update that needs that email, user name or login takes it over.

Role data saved by earlier builds of this store is **not** read. Those builds gave roles IDs derived from their names (`RavenIdentityRoles/admin`) with no `roles/` reservation, and `RavenIdentityUser.Roles` held lowercased role names. Those roles are found by name through an index query, but memberships stored as names don't match any role. To migrate, run a one-off script with the app stopped: for each old role, create it again through `RoleManager.CreateAsync`, which gives it a new ID and reservation; replace the old name in every user's `Roles` with the new role's ID; then delete the old role document.

## Limitations

- `GetUsersInRoleAsync`, `GetUsersForClaimAsync`, `UserManager.Users` and `RoleManager.Roles` use indexes, so very recent changes may be missing. So do lookups of users and roles saved outside the store, which have no reservation yet. Every other lookup reads a reservation or a document directly.

## Building and testing

```bash
dotnet build
dotnet test
```

The tests run against an embedded RavenDB server, one fresh database per test. No license is needed: without one the server runs with the limited AGPL feature set, which is enough. To use a license, set `RAVEN_License` or `RAVEN_LicensePath`.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
