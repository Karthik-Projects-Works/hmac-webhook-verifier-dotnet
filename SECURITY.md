# Security policy

## Scope

This is a reference implementation of HMAC-SHA256 signing and verification, not a complete production webhook security solution. The timestamp check bounds request freshness; applications must handle deduplication, authorization, TLS, secret storage, and idempotent processing.

## Reporting a vulnerability

Please do not publish vulnerability details, secret values, or exploitable examples in a public issue or pull request. If private vulnerability reporting is available, use the repository's [Security tab](https://github.com/Karthik-Projects-Works/hmac-webhook-verifier-dotnet/security). Otherwise contact the maintainer privately via [LinkedIn](https://www.linkedin.com/in/karthik-t-82b8b492/).

Include the affected revision, supported environment, impact, and minimal reproduction with synthetic data. Never send production webhook secrets or customer payloads.
