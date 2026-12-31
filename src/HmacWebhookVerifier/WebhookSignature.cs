using System.Security.Cryptography;
using System.Text;

namespace HmacWebhookVerifier;

public enum WebhookVerificationStatus
{
    Valid,
    MissingHeader,
    MalformedHeader,
    TimestampOutOfWindow,
    InvalidSignature
}

public sealed record WebhookVerificationResult(WebhookVerificationStatus Status, long? TimestampUnixSeconds = null)
{
    public bool IsValid => Status == WebhookVerificationStatus.Valid;
}

/// <summary>
/// Constant-time HMAC-SHA256 webhook signing and verification with a timestamp freshness window. The verifier does not deduplicate requests.
/// Header format: "t=&lt;unix_seconds&gt;,v1=&lt;lowercase_hex_hmac&gt;"
/// Signed payload: "&lt;unix_seconds&gt;.&lt;raw_utf8_body&gt;"
/// </summary>
public static class WebhookSignature
{
    public static byte[] ComputeDigest(string secret, long timestampUnixSeconds, string rawBody)
    {
        ArgumentException.ThrowIfNullOrEmpty(secret);
        ArgumentNullException.ThrowIfNull(rawBody);

        var keyBytes = Encoding.UTF8.GetBytes(secret);
        var payloadBytes = Encoding.UTF8.GetBytes($"{timestampUnixSeconds}.{rawBody}");
        return HMACSHA256.HashData(keyBytes, payloadBytes);
    }

    public static string ComputeHex(string secret, long timestampUnixSeconds, string rawBody) =>
        Convert.ToHexString(ComputeDigest(secret, timestampUnixSeconds, rawBody)).ToLowerInvariant();

    public static string BuildHeader(string secret, long timestampUnixSeconds, string rawBody) =>
        $"t={timestampUnixSeconds},v1={ComputeHex(secret, timestampUnixSeconds, rawBody)}";

    public static WebhookVerificationResult Verify(
        string secret,
        string? signatureHeader,
        string rawBody,
        TimeSpan tolerance,
        DateTimeOffset? utcNow = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(secret);
        ArgumentNullException.ThrowIfNull(rawBody);
        if (tolerance < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(tolerance), "Tolerance cannot be negative.");

        if (string.IsNullOrWhiteSpace(signatureHeader))
            return new WebhookVerificationResult(WebhookVerificationStatus.MissingHeader);

        if (!TryParseHeader(signatureHeader, out var timestamp, out var providedDigest))
            return new WebhookVerificationResult(WebhookVerificationStatus.MalformedHeader);

        var now = utcNow ?? DateTimeOffset.UtcNow;
        var delta = (now - DateTimeOffset.FromUnixTimeSeconds(timestamp)).Duration();
        if (delta > tolerance)
            return new WebhookVerificationResult(WebhookVerificationStatus.TimestampOutOfWindow, timestamp);

        var expectedDigest = ComputeDigest(secret, timestamp, rawBody);
        var matches = CryptographicOperations.FixedTimeEquals(expectedDigest, providedDigest);

        return new WebhookVerificationResult(
            matches ? WebhookVerificationStatus.Valid : WebhookVerificationStatus.InvalidSignature,
            timestamp);
    }

    private static bool TryParseHeader(string header, out long timestamp, out byte[] digest)
    {
        timestamp = 0;
        digest = Array.Empty<byte>();
        bool hasTimestamp = false;
        bool hasSignature = false;

        foreach (var part in header.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var idx = part.IndexOf('=');
            if (idx <= 0 || idx == part.Length - 1)
                return false;

            var key = part[..idx].Trim();
            var value = part[(idx + 1)..].Trim();

            if (key == "t")
            {
                if (!long.TryParse(value, out timestamp) || timestamp < 0)
                    return false;
                hasTimestamp = true;
            }
            else if (key == "v1")
            {
                try
                {
                    digest = Convert.FromHexString(value);
                }
                catch (FormatException)
                {
                    return false;
                }

                if (digest.Length != SHA256.HashSizeInBytes)
                    return false;

                hasSignature = true;
            }
        }

        return hasTimestamp && hasSignature;
    }
}

/// <summary>
/// Bounded exponential backoff calculator for webhook delivery retries.
/// </summary>
public static class ExponentialBackoff
{
    public static TimeSpan ComputeDelay(int attempt, TimeSpan baseDelay, TimeSpan maxDelay)
    {
        if (attempt < 1)
            throw new ArgumentOutOfRangeException(nameof(attempt), "Attempt must be >= 1.");
        if (baseDelay <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(baseDelay), "Base delay must be positive.");
        if (maxDelay < baseDelay)
            throw new ArgumentOutOfRangeException(nameof(maxDelay), "Max delay must be >= base delay.");

        var multiplier = Math.Pow(2, Math.Min(attempt - 1, 30));
        var ticks = baseDelay.Ticks * multiplier;
        if (ticks >= maxDelay.Ticks || double.IsInfinity(ticks))
            return maxDelay;

        return TimeSpan.FromTicks((long)ticks);
    }
}
