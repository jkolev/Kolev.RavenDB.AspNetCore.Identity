# Blazor Server sample

A minimal Blazor Web App using Kolev.RavenDB.AspNetCore.Identity for registration, login and logout.

## Run it

1. Start RavenDB, for example with Docker:

   ```bash
   docker run -d -p 8080:8080 -e RAVEN_Setup_Mode=None -e RAVEN_Security_UnsecuredAccessAllowed=PublicNetwork ravendb/ravendb
   ```

2. Open RavenDB Studio at http://localhost:8080 and create a database named `BlazorIdentityExample`.
3. From the repository root, run:

   ```bash
   dotnet run --project samples/BlazorServerExample
   ```

Then register an account and log in.

## Configuration

Settings live in `appsettings.json`:

```json
"RavenDB": {
  "Urls": [ "http://localhost:8080" ],
  "Database": "BlazorIdentityExample",
  "CertificatePath": null,
  "CertificatePassword": null
}
```

For a secured server, such as RavenDB Cloud, set `CertificatePath` to your client certificate (`.pfx`). A relative path is resolved from the project folder. Keep `CertificatePassword` in user secrets or an environment variable (`RavenDB__CertificatePassword`), not in the file.

## What to look at

- `Program.cs`: RavenDB and Identity registration, and the POST-only `/Account/Logout` endpoint with an antiforgery check.
- `Models/ApplicationUser.cs`: a user type with custom properties.
- `Components/Account/`: login, register and logout UI. `LocalUrl` keeps `?ReturnUrl=` from redirecting to other sites.
