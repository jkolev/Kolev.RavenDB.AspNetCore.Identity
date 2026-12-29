# Contributing

Thanks for your interest in improving Kolev.RavenDB.AspNetCore.Identity.

## Reporting bugs and requesting features

Open an [issue](https://github.com/jkolev/Kolev.RavenDB.AspNetCore.Identity/issues/new/choose). For bugs, include the
library version, your RavenDB server and client versions, and the smallest code that reproduces the problem.

Report security vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Development

You need the .NET 10 SDK. No RavenDB server or license is required: the tests start an embedded server.

```bash
dotnet build
dotnet test
```

## Pull requests

1. For anything bigger than a small fix, open an issue first so we can agree on the approach.
2. Add or update tests. Store changes should be covered by an integration test in `tests/`.
3. Keep changes to the compare/exchange reservations atomic with the user document. See "How uniqueness works" in
   the [README](README.md).
4. Keep comments short and about why, not what.
5. Make sure `dotnet build` has no warnings and `dotnet test` passes.
6. Add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) for user-visible changes.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
