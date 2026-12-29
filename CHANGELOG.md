# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `RavenUserStore<TUser>` for ASP.NET Core Identity: password, email, lockout, external login, phone number, security stamp and claims stores.
- Cluster-wide uniqueness for emails, user names and external logins through compare/exchange reservations, saved atomically with the user.
- Optimistic concurrency through `ConcurrencyStamp`.
- `RavenIdentityUserClaim` for storing claims.
- Integration tests against an embedded RavenDB server.
- Blazor Server sample.

### Known limitations

- Roles, two-factor authentication and authentication tokens aren't implemented yet.
