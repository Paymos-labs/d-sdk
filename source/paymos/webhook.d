module paymos.webhook;

import std.conv : to;
import std.datetime.systime : Clock;
import std.digest : toHexString, LetterCase;
import std.digest.hmac : hmac;
import std.digest.sha : SHA256;
import std.math : abs;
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

/// Verify a Paymos `X-Webhook-Signature` header (`t=<unix>,v1=<hex>`) with dual-v1 rotation support.
bool verifyWebhookSignature(
    string secret,
    string signatureHeader,
    string rawBody,
    long toleranceSeconds = 300,
    long nowUnix = 0
) @safe
{
    if (secret.strip().length == 0 || signatureHeader.strip().length == 0)
        return false;

    long timestamp = -1;
    string[] candidates;

    foreach (part; signatureHeader.split(","))
    {
        auto kv = part.strip().split("=");
        if (kv.length != 2)
            continue;
        auto key = kv[0].strip();
        auto val = kv[1].strip();
        if (key == "t")
        {
            try
            {
                timestamp = val.to!long;
            }
            catch (Exception)
            {
                return false;
            }
        }
        else if (key == "v1" && val.length > 0)
        {
            candidates ~= val.toLower();
        }
    }

    if (timestamp <= 0 || candidates.length == 0)
        return false;

    long current = nowUnix > 0 ? nowUnix : Clock.currTime().toUnixTime();
    if (abs(current - timestamp) > toleranceSeconds)
        return false;

    auto expected = computeWebhookSignatureHex(secret.strip(), timestamp, rawBody);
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
}
