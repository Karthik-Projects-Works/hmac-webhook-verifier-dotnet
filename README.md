# HMAC Webhook Verifier (.NET 10 LTS)

[![.NET CI](https://github.com/Karthik-Projects-Works/hmac-webhook-verifier-dotnet/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik-Projects-Works/hmac-webhook-verifier-dotnet/actions/workflows/ci.yml)
[![.NET 10 LTS](https://img.shields.io/badge/.NET-10.0-512BD4?logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A small, zero-dependency **.NET 10 LTS** library for **HMAC-SHA256 webhook signing and verification** with constant-time comparison and a configurable timestamp freshness window, plus a bounded **exponential backoff** retry helper.

> Original open-source reference library by **Karthik T** ([karthik-dotnet.vercel.app](https://karthik-dotnet.vercel.app) · [LinkedIn](https://www.linkedin.com/in/karthik-t-82b8b492/)).

## How Verification Works

```mermaid
sequenceDiagram
    participant Sender as Payment / SaaS Provider
    participant API as Your .NET Webhook Endpoint
    Sender->>API: POST /webhooks (raw JSON body + X-Signature: t=...,v1=...)
    API->>API: 1. Parse header (t, v1)
    API->>API: 2. Reject if |now - t| > tolerance
    API->>API: 3. Compute HMAC-SHA256(secret, "t.rawBody")
    API->>API: 4. CryptographicOperations.FixedTimeEquals(...)
    API-->>Sender: 200 OK (or 401 Unauthorized)
```

## Usage

```csharp
using HmacWebhookVerifier;

// Sender side
var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
string header = WebhookSignature.BuildHeader(webhookSecret, timestamp, rawJsonBody);

// Receiver side
var result = WebhookSignature.Verify(
    secret: webhookSecret,
    signatureHeader: header,
    rawBody: rawJsonBody,
    tolerance: TimeSpan.FromMinutes(5));

if (!result.IsValid)
{
    // Inspect result.Status: MissingHeader, MalformedHeader, TimestampOutOfWindow, InvalidSignature
}

// Retry backoff helper
TimeSpan wait = ExponentialBackoff.ComputeDelay(
    attempt: 3,
    baseDelay: TimeSpan.FromSeconds(2),
    maxDelay: TimeSpan.FromSeconds(60));
```

## Run Tests

Install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) before running:

```bash
dotnet test tests/HmacWebhookVerifier.Tests/HmacWebhookVerifier.Tests.csproj
```

## Security Notes
- Always verify against the **raw UTF-8 request body** before deserializing JSON.
- Always compare digests in **constant time** (`CryptographicOperations.FixedTimeEquals`).
- Reject timestamps outside a short freshness window (e.g., 5 minutes), and keep clocks synchronized.
- **Replay limitation:** The verifier is stateless. It rejects timestamps outside the configured window, but an authentic request can be replayed within that window. For non-idempotent operations, validate the signature first, then deduplicate using a signed event ID, or an appropriate durable idempotency key, before applying side effects.
- Store webhook secrets in environment variables or a secret manager—never in source control.

For vulnerability reports, see [SECURITY.md](SECURITY.md). For development steps, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License
MIT © [Karthik T](https://github.com/Karthik-Projects-Works)
