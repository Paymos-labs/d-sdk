module paymos.webhook;

import std.conv : to;
import std.datetime.systime : Clock;
import std.digest : toHexString, LetterCase;
import std.digest.hmac : hmac;
import std.digest.sha : SHA256;
import std.string : split, strip, toLower;

/// Constant-time string comparison for HMAC digests.
bool constantTimeEqual(string a, string b) pure @safe nothrow
{
    if (a.length != b.length)
        return false;
    ubyte diff = 0;
    foreach (i; 0 .. a.length)
    {
        diff |= cast(ubyte)(a[i] ^ b[i]);
    }
    return diff == 0;
}

/// Compute hex HMAC-SHA256 signature for a Paymos webhook payload (`t=<ts>.<rawBody>`).
string computeWebhookSignatureHex(string secret, long timestamp, string rawBody) pure @safe
{
    auto signed = timestamp.to!string ~ "." ~ rawBody;
    auto digest = hmac!SHA256(cast(const(ubyte)[]) secret)
        .put(cast(const(ubyte)[]) signed)
        .finish();
    return digest[].toHexString!(LetterCase.lower).idup;
}

private bool parseStrictTimestamp(string raw, out long result) pure @safe nothrow
{
    result = 0;
    if (raw.length == 0 || raw.length > 12)
        return false;
    if (raw.length > 1 && raw[0] == '0')
        return false;
    long acc = 0;
    foreach (char c; raw)
    {
        if (c < '0' || c > '9')
            return false;
        acc = acc * 10 + (c - '0');
    }
    result = acc;
    return true;
}

private bool isHex64(string raw) pure @safe nothrow
{
    if (raw.length != 64)
        return false;
    foreach (char c; raw)
    {
        const bool ok = (c >= '0' && c <= '9')
            || (c >= 'a' && c <= 'f')
            || (c >= 'A' && c <= 'F');
        if (!ok)
            return false;
    }
    return true;
}

/// Verify a Paymos `X-Webhook-Signature` header (`t=<unix>,v1=<hex>`) with dual-v1 rotation support.
bool verifyWebhookSignature(
    string secret,
    string signatureHeader,
    string rawBody,
    long toleranceSeconds = 300,
    long nowUnix = 0
) @safe
{
    if (toleranceSeconds <= 0)
        return false;
    auto cleanSecret = secret.strip();
    if (cleanSecret.length == 0 || signatureHeader.strip().length == 0)
        return false;

    bool hasTimestamp = false;
    long timestamp = 0;
    string[] candidates;

    foreach (part; signatureHeader.split(","))
    {
        auto trimmedPart = part.strip();
        if (trimmedPart.length == 0)
            continue;
        auto kv = trimmedPart.split("=");
        if (kv.length != 2)
            continue;
        auto key = kv[0].strip();
        auto val = kv[1].strip();
        if (key == "t")
        {
            if (hasTimestamp)
                return false;
            if (!parseStrictTimestamp(val, timestamp))
                return false;
            hasTimestamp = true;
        }
        else if (key == "v1" && isHex64(val))
        {
            if (candidates.length >= 16)
                return false;
            candidates ~= val.toLower();
        }
    }

    if (!hasTimestamp || timestamp <= 0 || candidates.length == 0)
        return false;

    long current = nowUnix > 0 ? nowUnix : Clock.currTime().toUnixTime();
    const ulong diff = (current >= timestamp)
        ? (cast(ulong) current - cast(ulong) timestamp)
        : (cast(ulong) timestamp - cast(ulong) current);
    if (diff > cast(ulong) toleranceSeconds)
        return false;

    auto expected = computeWebhookSignatureHex(cleanSecret, timestamp, rawBody);
    foreach (cand; candidates)
    {
        if (constantTimeEqual(expected, cand))
            return true;
    }
    return false;
}

unittest
{
    // Canonical dual-v1 webhook vector (plugins/sdk-conformance/contract.json)
    enum secret = "whsec_test_secret";
    enum ts = 1700000000L;
    enum bodyJson = `{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}`;
    enum expected = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    assert(computeWebhookSignatureHex(secret, ts, bodyJson) == expected);
    enum header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=" ~ expected;

    assert(verifyWebhookSignature(secret, header, bodyJson, 300, ts));
    assert(!verifyWebhookSignature(secret, header, bodyJson ~ " ", 300, ts));
    assert(!verifyWebhookSignature(secret, header, bodyJson, 300, ts + 600));
    assert(!verifyWebhookSignature(secret, header, bodyJson, 0, ts));
    assert(!verifyWebhookSignature(secret, header, bodyJson, -1, ts));
    assert(!verifyWebhookSignature(secret, "t=1700000000," ~ header, bodyJson, 300, ts));
    assert(!verifyWebhookSignature(secret, "t=-9223372036854775808,v1=" ~ expected, bodyJson, 300, ts));
    assert(!verifyWebhookSignature(secret, "t=+1700000000,v1=" ~ expected, bodyJson, 300, ts));
    assert(!verifyWebhookSignature(secret, "t=1_700_000_000,v1=" ~ expected, bodyJson, 300, ts));
    assert(!verifyWebhookSignature(secret, "t=0x6553f100,v1=" ~ expected, bodyJson, 300, ts));
    assert(!verifyWebhookSignature(secret, "t=01700000000,v1=" ~ expected, bodyJson, 300, ts));
    assert(!verifyWebhookSignature(secret, "t=9999999999999,v1=" ~ expected, bodyJson, 300, ts));
}
