using Xunit;

namespace HmacWebhookVerifier.Tests;

public class WebhookSignatureTests
{
    private const string Secret = "whsec_test_secret_key_for_unit_tests";
    private const string Body = "{\"event\":\"payment.succeeded\",\"amount\":49900,\"currency\":\"INR\"}";
    private static readonly DateTimeOffset FixedNow = DateTimeOffset.FromUnixTimeSeconds(1_767_000_000);
    private static readonly TimeSpan FiveMinutes = TimeSpan.FromMinutes(5);

    [Fact]
    public void Verify_ReturnsValid_ForAuthenticSignatureInsideWindow()
    {
        var ts = FixedNow.AddSeconds(-30).ToUnixTimeSeconds();
        var header = WebhookSignature.BuildHeader(Secret, ts, Body);

        var result = WebhookSignature.Verify(Secret, header, Body, FiveMinutes, FixedNow);

        Assert.True(result.IsValid);
        Assert.Equal(WebhookVerificationStatus.Valid, result.Status);
        Assert.Equal(ts, result.TimestampUnixSeconds);
    }

    [Fact]
    public void Verify_AcceptsRepeatedAuthenticRequestInsideWindow()
    {
        var timestamp = FixedNow.ToUnixTimeSeconds();
        var header = WebhookSignature.BuildHeader(Secret, timestamp, Body);

        // Freshness is not deduplication: both checks succeed while the request is current.
        Assert.True(WebhookSignature.Verify(Secret, header, Body, FiveMinutes, FixedNow).IsValid);
        Assert.True(WebhookSignature.Verify(Secret, header, Body, FiveMinutes, FixedNow.AddSeconds(1)).IsValid);
    }

    [Fact]
    public void Verify_AcceptsUppercaseHexSignature()
    {
        var ts = FixedNow.ToUnixTimeSeconds();
        var hex = WebhookSignature.ComputeHex(Secret, ts, Body).ToUpperInvariant();
        var header = $"t={ts},v1={hex}";

        var result = WebhookSignature.Verify(Secret, header, Body, FiveMinutes, FixedNow);

        Assert.True(result.IsValid);
    }

    [Fact]
    public void Verify_RejectsTamperedBody()
    {
        var ts = FixedNow.ToUnixTimeSeconds();
        var header = WebhookSignature.BuildHeader(Secret, ts, Body);
        var tampered = Body.Replace("49900", "1");

        var result = WebhookSignature.Verify(Secret, header, tampered, FiveMinutes, FixedNow);

        Assert.False(result.IsValid);
        Assert.Equal(WebhookVerificationStatus.InvalidSignature, result.Status);
    }

    [Fact]
    public void Verify_RejectsWrongSecret()
    {
        var ts = FixedNow.ToUnixTimeSeconds();
        var header = WebhookSignature.BuildHeader("whsec_other", ts, Body);

        var result = WebhookSignature.Verify(Secret, header, Body, FiveMinutes, FixedNow);

        Assert.Equal(WebhookVerificationStatus.InvalidSignature, result.Status);
    }

    [Theory]
    [InlineData(-301)]
    [InlineData(301)]
    public void Verify_RejectsTimestampOutsideTolerance(int offsetSeconds)
    {
        var ts = FixedNow.AddSeconds(offsetSeconds).ToUnixTimeSeconds();
        var header = WebhookSignature.BuildHeader(Secret, ts, Body);

        var result = WebhookSignature.Verify(Secret, header, Body, FiveMinutes, FixedNow);

        Assert.Equal(WebhookVerificationStatus.TimestampOutOfWindow, result.Status);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Verify_ReturnsMissingHeader_WhenEmpty(string? header)
    {
        var result = WebhookSignature.Verify(Secret, header, Body, FiveMinutes, FixedNow);
        Assert.Equal(WebhookVerificationStatus.MissingHeader, result.Status);
    }

    [Theory]
    [InlineData("invalid")]
    [InlineData("t=abc,v1=deadbeef")]
    [InlineData("t=1767000000,v1=not-hex")]
    [InlineData("t=1767000000,v1=abcd")]
    [InlineData("t=1767000000")]
    public void Verify_ReturnsMalformedHeader_ForInvalidFormats(string header)
    {
        var result = WebhookSignature.Verify(Secret, header, Body, FiveMinutes, FixedNow);
        Assert.Equal(WebhookVerificationStatus.MalformedHeader, result.Status);
    }

    [Fact]
    public void ExponentialBackoff_DoublesAndCapsAtMax()
    {
        var baseDelay = TimeSpan.FromSeconds(2);
        var maxDelay = TimeSpan.FromSeconds(30);

        Assert.Equal(TimeSpan.FromSeconds(2), ExponentialBackoff.ComputeDelay(1, baseDelay, maxDelay));
        Assert.Equal(TimeSpan.FromSeconds(4), ExponentialBackoff.ComputeDelay(2, baseDelay, maxDelay));
        Assert.Equal(TimeSpan.FromSeconds(8), ExponentialBackoff.ComputeDelay(3, baseDelay, maxDelay));
        Assert.Equal(TimeSpan.FromSeconds(16), ExponentialBackoff.ComputeDelay(4, baseDelay, maxDelay));
        Assert.Equal(TimeSpan.FromSeconds(30), ExponentialBackoff.ComputeDelay(5, baseDelay, maxDelay));
        Assert.Equal(TimeSpan.FromSeconds(30), ExponentialBackoff.ComputeDelay(50, baseDelay, maxDelay));
    }
}
