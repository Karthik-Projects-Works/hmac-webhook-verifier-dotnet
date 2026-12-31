# Contributing

This reference library demonstrates HMAC-SHA256 verification, timestamp freshness checks, and bounded exponential backoff. Small, focused contributions are welcome.

## Development

Install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0), then run:

```bash
dotnet restore tests/HmacWebhookVerifier.Tests/HmacWebhookVerifier.Tests.csproj
dotnet build tests/HmacWebhookVerifier.Tests/HmacWebhookVerifier.Tests.csproj --no-restore --configuration Release
dotnet test tests/HmacWebhookVerifier.Tests/HmacWebhookVerifier.Tests.csproj --no-build --configuration Release --verbosity normal
```

Keep changes to a focused branch, add or update tests for behavior changes, and document any API or security assumptions. Use synthetic fixtures only, and do not commit credentials or private payloads.

Submit a pull request against `main` with a description of the change, affected behavior, and test results. For suspected vulnerabilities, follow [SECURITY.md](SECURITY.md).
