# HMAC Webhook Verifier (.NET 8)

[![.NET CI](https://github.com/Karthik-Projects-Works/hmac-webhook-verifier-dotnet/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik-Projects-Works/hmac-webhook-verifier-dotnet/actions/workflows/ci.yml)
[![.NET 8](https://img.shields.io/badge/.NET-8.0-512BD4?logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A small, zero-dependency **.NET 8** library for **HMAC-SHA256 webhook signing and verification** with constant-time comparison and timestamp replay-attack protection, plus a bounded **exponential backoff** retry helper.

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

```bash
dotnet test tests/HmacWebhookVerifier.Tests/HmacWebhookVerifier.Tests.csproj
```

## Security Notes
- Always verify against the **raw UTF-8 request body** before deserializing JSON.
- Always compare digests in **constant time** (`CryptographicOperations.FixedTimeEquals`).
- Reject timestamps outside a short replay window (e.g., 5 minutes).
- Store webhook secrets in environment variables or a secret manager—never in source control.

## License
MIT © [Karthik T](https://github.com/Karthik-Projects-Works)
