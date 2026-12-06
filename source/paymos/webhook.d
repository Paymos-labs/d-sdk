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
    enum secret = "whsec_d_sdk_test";
    enum ts = 1765000000L;
    enum bodyJson = `{"event_id":"evt_1","event_type":"invoice.paid","data":{"invoice_id":"inv_1"}}`;
    auto sig = computeWebhookSignatureHex(secret, ts, bodyJson);
    auto header = "t=1765000000,v1=0000000000000000000000000000000000000000000000000000000000000000,v1=" ~ sig;

    assert(verifyWebhookSignature(secret, header, bodyJson, 300, ts));
    assert(!verifyWebhookSignature(secret, header, bodyJson ~ " ", 300, ts));
    assert(!verifyWebhookSignature(secret, header, bodyJson, 300, ts + 600));
}
