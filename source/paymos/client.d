module paymos.client;

import std.algorithm : canFind, endsWith, startsWith;
import std.array : split;
import std.ascii : isAlphaNum, isDigit;
import std.base64 : Base64;
import std.conv : to;
import std.datetime.systime : Clock;
import std.digest : toHexString, LetterCase;
import std.digest.hmac : hmac;
import std.digest.sha : SHA256, sha256Of;
import std.exception : enforce;
import std.json : JSONValue, parseJSON;
import std.net.curl : HTTP;
import std.string : indexOf, lastIndexOf, strip, toLower, toUpper;

private bool hasControlChars(string s) pure @safe nothrow @nogc
{
    foreach (c; s)
    {
        if (cast(ubyte) c < 0x20 || cast(ubyte) c == 0x7f)
            return true;
    }
    return false;
}

private bool isNumericOrHexLabel(string label) pure @safe nothrow @nogc
{
    if (label.length == 0)
        return false;
    if (label.length > 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X'))
    {
        foreach (c; label[2 .. $])
        {
            const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex)
                return false;
        }
        return true;
    }
    foreach (c; label)
    {
        if (!isDigit(c))
            return false;
    }
    return true;
}

private bool isNonPublicIpv4Literal(string host) pure @safe
{
    auto parts = host.split(".");
    if (parts.length == 0)
        return true;
    bool allNumeric = true;
    foreach (part; parts)
    {
        if (!isNumericOrHexLabel(part))
        {
            allNumeric = false;
            break;
        }
    }
    if (!allNumeric)
        return false;
    if (parts.length != 4)
        return true;
    ubyte[4] octets;
    foreach (i, part; parts)
    {
        if (part.length == 0 || part.length > 3 || (part.length > 1 && part[0] == '0'))
            return true;
        uint val = 0;
        foreach (c; part)
        {
            if (!isDigit(c))
                return true;
            val = val * 10 + cast(uint)(c - '0');
        }
        if (val > 255)
            return true;
        octets[i] = cast(ubyte) val;
    }
    auto b0 = octets[0];
    auto b1 = octets[1];
    return b0 == 0
        || b0 == 10
        || (b0 == 100 && (b1 & 0xC0) == 64)
        || b0 == 127
        || (b0 == 169 && b1 == 254)
        || (b0 == 172 && b1 >= 16 && b1 <= 31)
        || (b0 == 192 && b1 == 168)
        || (b0 == 198 && (b1 == 18 || b1 == 19))
        || b0 >= 224;
}

private bool parseIpv6Groups(string host, ref ushort[8] outGroups) pure @safe
{
    if (host.length == 0 || host.canFind('.') || host.canFind('%'))
        return false;

    static bool parsePart(string part, ref ushort[] dst) pure @safe
    {
        if (part.length == 0)
            return true;
        foreach (seg; part.split(":"))
        {
            if (seg.length == 0 || seg.length > 4)
                return false;
            ushort val = 0;
            foreach (c; seg)
            {
                ushort d;
                if (c >= '0' && c <= '9')
                    d = cast(ushort)(c - '0');
                else if (c >= 'a' && c <= 'f')
                    d = cast(ushort)(10 + (c - 'a'));
                else if (c >= 'A' && c <= 'F')
                    d = cast(ushort)(10 + (c - 'A'));
                else
                    return false;
                val = cast(ushort)((val << 4) | d);
            }
            dst ~= val;
        }
        return true;
    }

    auto dbl = host.indexOf("::");
    ushort[] left;
    ushort[] right;
    if (dbl < 0)
    {
        if (!parsePart(host, left) || left.length != 8)
            return false;
        foreach (i; 0 .. 8)
            outGroups[i] = left[i];
        return true;
    }
    if (host[dbl + 2 .. $].indexOf("::") >= 0)
        return false;
    if (!parsePart(host[0 .. dbl], left) || !parsePart(host[dbl + 2 .. $], right))
        return false;
    if (left.length + right.length >= 8)
        return false;
    outGroups[] = 0;
    foreach (i, v; left)
        outGroups[i] = v;
    const size_t offset = 8 - right.length;
    foreach (i, v; right)
        outGroups[offset + i] = v;
    return true;
}

private bool isNonPublicIpv6Groups(const ref ushort[8] g) pure @safe nothrow @nogc
{
    const bool first4Zero = g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0;
    if (first4Zero && g[4] == 0 && (g[5] == 0 || g[5] == 0xFFFF))
        return true;
    if (first4Zero && g[4] == 0xFFFF && g[5] == 0)
        return true;
    if (g[0] == 0x0064 && g[1] == 0xFF9B)
        return true;
    if ((g[0] & 0xFFC0) == 0xFE80 || (g[0] & 0xFFC0) == 0xFEC0)
        return true;
    if ((g[0] & 0xFE00) == 0xFC00 || (g[0] & 0xFF00) == 0xFF00)
        return true;
    if (g[0] == 0x2001 && g[1] == 0x0DB8)
        return true;
    if (g[0] == 0x0100 && g[1] == 0 && g[2] == 0 && g[3] == 0)
        return true;
    return false;
}

/// Validate that `baseUrl` is a strict public `https://` origin without percent-encoding, path, userinfo, query, fragment, or control chars.
package string validateBaseUrl(string raw) pure @safe
{
    enforce(!hasControlChars(raw), "PaymosClient baseUrl must not contain control characters.");
    enforce(!raw.canFind('%'), "PaymosClient baseUrl must not contain percent-encoding ('%').");
    auto trimmed = raw.strip();
    if (trimmed.length == 0)
        return DEFAULT_BASE_URL;

    auto lower = trimmed.toLower();
    enforce(lower.startsWith("https://"), "PaymosClient baseUrl must use the https:// scheme.");
    auto rest = trimmed["https://".length .. $];
    enforce(rest.length > 0, "PaymosClient baseUrl must specify a host.");
    enforce(!rest.canFind('?') && !rest.canFind('#') && !rest.canFind('@') && !rest.canFind('\\') && !rest.canFind(' '),
        "PaymosClient baseUrl must not contain userinfo, query, fragment, backslash, or whitespace.");

    auto slashIdx = rest.indexOf('/');
    string authority;
    string normalized;
    if (slashIdx >= 0)
    {
        auto rawPath = rest[slashIdx .. $];
        enforce(rawPath == "/", "PaymosClient baseUrl must not include a path.");
        authority = rest[0 .. slashIdx];
        normalized = trimmed[0 .. $ - 1];
    }
    else
    {
        authority = rest;
        normalized = trimmed;
    }
    enforce(authority.length > 0, "PaymosClient baseUrl must specify a non-empty host.");

    string host;
    string portStr;
    if (authority[0] == '[')
    {
        auto closeIdx = authority.indexOf(']');
        enforce(closeIdx > 1, "PaymosClient baseUrl contains malformed IPv6 host.");
        host = authority[1 .. closeIdx].toLower();
        auto tail = authority[closeIdx + 1 .. $];
        if (tail.length > 0)
        {
            enforce(tail[0] == ':' && tail.length > 1, "PaymosClient baseUrl contains invalid port.");
            portStr = tail[1 .. $];
        }
        ushort[8] ipv6Groups;
        enforce(parseIpv6Groups(host, ipv6Groups) && !isNonPublicIpv6Groups(ipv6Groups),
            "PaymosClient baseUrl must not target malformed, loopback, link-local, site-local, multicast, unique-local, NAT64, or IPv4-embedded IPv6 addresses.");
    }
    else
    {
        auto colonIdx = authority.lastIndexOf(':');
        if (colonIdx >= 0)
        {
            enforce(authority.indexOf(':') == colonIdx, "PaymosClient baseUrl contains malformed host/port.");
            host = authority[0 .. colonIdx].toLower();
            portStr = authority[colonIdx + 1 .. $];
            enforce(portStr.length > 0, "PaymosClient baseUrl contains empty port.");
        }
        else
        {
            host = authority.toLower();
        }
        while (host.length > 0 && host[$ - 1] == '.')
            host = host[0 .. $ - 1];
        enforce(host.length > 0, "PaymosClient baseUrl must specify a host.");
        enforce(host != "localhost" && host != "metadata" && host != "metadata.google.internal"
            && !host.endsWith(".localhost") && !host.endsWith(".local")
            && !host.endsWith(".localdomain") && !host.endsWith(".internal"),
            "PaymosClient baseUrl must not target localhost or internal host names.");
        enforce(!isNonPublicIpv4Literal(host),
            "PaymosClient baseUrl must not target loopback, private, link-local, or reserved IPv4 addresses.");
    }

    if (portStr.length > 0)
    {
        enforce(portStr.length <= 5, "PaymosClient baseUrl port out of range.");
        uint port = 0;
        foreach (c; portStr)
        {
            enforce(isDigit(c), "PaymosClient baseUrl port must be numeric.");
            port = port * 10 + cast(uint)(c - '0');
        }
        enforce(port >= 1 && port <= 65535, "PaymosClient baseUrl port out of range.");
    }

    return normalized;
}

/// Validate `invoiceId` to prevent path traversal and header/query injection (`^[A-Za-z0-9_-]{1,128}$`).
package string validateInvoiceId(string raw) pure @safe
{
    enforce(!hasControlChars(raw), "invoiceId must not contain control characters.");
    auto id = raw.strip();
    enforce(id.length > 0 && id.length <= 128, "invoiceId must be 1..128 characters.");
    foreach (c; id)
    {
        enforce(isAlphaNum(c) || c == '_' || c == '-',
            "invoiceId contains invalid characters (allowed: A-Z, a-z, 0-9, _, -).");
    }
    return id;
}

/// Default Paymos Merchant API base URL (shared by Sandbox pk_test_* and Production pk_live_*).
enum string DEFAULT_BASE_URL = "https://api.paymos.io";

/// Supported canonical Paymos mainnet deposit networks.
enum string[] SUPPORTED_NETWORKS = [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM",
    "OPTIMISM", "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
];

/// Input parameters for creating a hosted Paymos invoice (`POST /v1/invoices`).
struct CreateInvoiceParams
{
    string projectId;
    string amount;
    string currency = "USDT";
    string externalOrderId;
    string network;
    string clientId;
}

/// Canonical subset of a Paymos invoice response (`invoice_id`, `payment_url`, `status`).
struct InvoiceResponse
{
    string invoiceId;
    string paymentUrl;
    string status;
    JSONValue raw;
}

/// Build the canonical Paymos v1 string-to-sign:
/// `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_sha256_hex_or_empty}`
string buildStringToSign(long timestamp, string method, string path, string query, string bodyContent) pure @safe
{
    string bodyHash = "";
    if (bodyContent.length > 0)
    {
        auto hash = sha256Of(cast(const(ubyte)[]) bodyContent);
        bodyHash = hash[].toHexString!(LetterCase.lower).idup;
    }
    return timestamp.to!string ~ "\n" ~ method.toUpper() ~ "\n" ~ path ~ "\n" ~ query ~ "\n" ~ bodyHash;
}

/// Compute the canonical Paymos API Authorization header (`HMAC-SHA256 {api_key}:{base64_signature}`).
string computeAuthorizationHeader(
    string apiKey,
    string apiSecret,
    long timestamp,
    string method,
    string path,
    string query = "",
    string bodyContent = ""
) pure @safe
{
    auto message = buildStringToSign(timestamp, method, path, query, bodyContent);
    auto digest = hmac!SHA256(cast(const(ubyte)[]) apiSecret)
        .put(cast(const(ubyte)[]) message)
        .finish();
    auto sig = Base64.encode(digest[]);
    return "HMAC-SHA256 " ~ apiKey ~ ":" ~ sig;
}

/// Official D client for the Paymos Merchant API (https://paymos.io/docs/server-sdks).
class PaymosClient
{
    private string apiKey;
    private string apiSecret;
    private string baseUrl;

    this(string apiKey, string apiSecret, string baseUrl = DEFAULT_BASE_URL)
    {
        enforce(!hasControlChars(apiKey) && !hasControlChars(apiSecret),
            "PaymosClient apiKey and apiSecret must not contain control characters.");
        this.apiKey = apiKey.strip();
        this.apiSecret = apiSecret.strip();
        enforce(this.apiKey.length > 0 && this.apiSecret.length > 0, "PaymosClient requires non-empty apiKey and apiSecret.");
        this.baseUrl = validateBaseUrl(baseUrl);
    }

    /// Create a hosted invoice (`POST /v1/invoices`).
    InvoiceResponse createInvoice(CreateInvoiceParams params)
    {
        enforce(params.projectId.strip().length > 0, "projectId is required.");
        enforce(params.amount.strip().length > 0, "amount is required.");
        enforce(params.externalOrderId.strip().length > 0, "externalOrderId is required.");

        JSONValue payload = JSONValue([
            "project_id": JSONValue(params.projectId.strip()),
            "amount": JSONValue(params.amount.strip()),
            "currency": JSONValue(params.currency.strip().toUpper()),
            "external_order_id": JSONValue(params.externalOrderId.strip()),
        ]);

        if (params.network.strip().length > 0)
        {
            auto net = params.network.strip().toUpper();
            enforce(SUPPORTED_NETWORKS.canFind(net), "Unsupported Paymos network: " ~ net);
            payload["network"] = JSONValue(net);
        }
        if (params.clientId.strip().length > 0)
        {
            payload["client_id"] = JSONValue(params.clientId.strip());
        }

        auto jsonRes = request("POST", "/v1/invoices", "", payload.toString());
        return parseInvoiceResponse(jsonRes);
    }

    /// Fetch an invoice by ID (`GET /v1/invoices/{invoiceId}`).
    InvoiceResponse getInvoice(string invoiceId)
    {
        auto safeId = validateInvoiceId(invoiceId);
        auto jsonRes = request("GET", "/v1/invoices/" ~ safeId, "", "");
        return parseInvoiceResponse(jsonRes);
    }

    /// Parse canonical `invoice_id` / `payment_url` wire fields from JSON.
    static InvoiceResponse parseInvoiceResponse(JSONValue raw)
    {
        InvoiceResponse outRes;
        outRes.raw = raw;
        if ("invoice_id" in raw)
            outRes.invoiceId = raw["invoice_id"].str;
        else if ("invoiceId" in raw)
            outRes.invoiceId = raw["invoiceId"].str;

        if ("payment_url" in raw)
            outRes.paymentUrl = raw["payment_url"].str;
        else if ("paymentUrl" in raw)
            outRes.paymentUrl = raw["paymentUrl"].str;

        if ("status" in raw)
            outRes.status = raw["status"].str;

        enforce(outRes.invoiceId.length > 0, "Paymos API response missing invoice_id.");
        return outRes;
    }

    private JSONValue request(string method, string path, string query, string bodyContent)
    {
        auto ts = Clock.currTime().toUnixTime();
        string signedQuery = (query.length > 0 && query[0] != '?') ? ("?" ~ query) : query;
        auto authHeader = computeAuthorizationHeader(apiKey, apiSecret, ts, method, path, signedQuery, bodyContent);

        auto url = baseUrl ~ path ~ signedQuery;

        string responseBody;
        auto http = HTTP(url);
        http.maxRedirects = 0;
        http.addRequestHeader("Authorization", authHeader);
        http.addRequestHeader("X-Request-Timestamp", ts.to!string);
        http.addRequestHeader("Accept", "application/json");
        if (method == "POST")
        {
            http.method = HTTP.Method.post;
            if (bodyContent.length > 0)
            {
                http.addRequestHeader("Content-Type", "application/json");
                http.setPostData(bodyContent, "application/json");
            }
        }
        else
        {
            http.method = HTTP.Method.get;
        }

        http.onReceive = (ubyte[] data) {
            responseBody ~= cast(const(char)[]) data;
            return data.length;
        };
        http.perform();
        auto statusCode = http.statusLine.code;
        enforce(statusCode >= 200 && statusCode < 300,
            "Paymos API request failed with HTTP status " ~ statusCode.to!string ~ ".");
        return parseJSON(responseBody);
    }
}

unittest
{
    // Canonical Paymos SDK conformance vectors (plugins/sdk-conformance/contract.json)
    assert(
        computeAuthorizationHeader("pk_test_key", "sk_test_secret", 1700000000, "POST", "/v1/invoices", "", `{"amount":"10.00"}`)
        == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    );
    assert(
        computeAuthorizationHeader("pk_test_key", "sk_test_secret", 1700000000, "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "")
        == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    );
    assert(
        computeAuthorizationHeader("pk_test_key", "sk_test_secret", 1700000000, "GET", "/v1/invoices", "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", "")
        == "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    );

    auto parsed = PaymosClient.parseInvoiceResponse(parseJSON(
        `{"invoice_id":"inv_d_1","payment_url":"https://pay.paymos.io/i/inv_d_1","status":"awaiting_client"}`
    ));
    assert(parsed.invoiceId == "inv_d_1");
    assert(parsed.paymentUrl == "https://pay.paymos.io/i/inv_d_1");
    assert(parsed.status == "awaiting_client");

    import std.exception : assertThrown;
    assert(validateBaseUrl("https://api.paymos.io") == "https://api.paymos.io");
    assert(validateBaseUrl("https://api.paymos.io/") == "https://api.paymos.io");
    assert(validateBaseUrl("https://api.paymos.io:8443/") == "https://api.paymos.io:8443");
    assert(validateBaseUrl("https://[2606:4700:4700::1111]/") == "https://[2606:4700:4700::1111]");
    assert(validateBaseUrl("") == DEFAULT_BASE_URL);
    assertThrown(validateBaseUrl("http://api.paymos.io"));
    assertThrown(validateBaseUrl("file:///etc/passwd"));
    assertThrown(validateBaseUrl("https://user:pass@api.paymos.io"));
    assertThrown(validateBaseUrl("https://127.0.0.1"));
    assertThrown(validateBaseUrl("https://169.254.169.254"));
    assertThrown(validateBaseUrl("https://localhost"));
    assertThrown(validateBaseUrl("https://api.paymos.io:abc"));
    assertThrown(validateBaseUrl("https://api.paymos.io\r\nX-Test: 1"));
    assertThrown(validateBaseUrl("https://%6c%6f%63%61%6c%68%6f%73%74"));
    assertThrown(validateBaseUrl("https://%31%32%37.0.0.1"));
    assertThrown(validateBaseUrl("https://api.paymos.io%2Fevil.example"));
    assertThrown(validateBaseUrl("https://api.paymos.io/%2e%2e"));
    assertThrown(validateBaseUrl("https://api.paymos.io/prefix"));
    assertThrown(validateBaseUrl("https://api.paymos.io/v1"));
    assertThrown(validateBaseUrl("https://api.paymos.io/v1/"));
    assertThrown(validateBaseUrl("https://api.paymos.io//"));
    assertThrown(validateBaseUrl("https://api.paymos.io///"));
    assertThrown(validateBaseUrl("https:///"));
    assertThrown(validateBaseUrl("https://[2606:4700:4700::1111]//"));
    assertThrown(validateBaseUrl("https://[2606:4700:4700::1111]/v1"));
    assert(validateInvoiceId("inv_abc-123") == "inv_abc-123");
    assertThrown(validateInvoiceId("../withdrawals"));
    assertThrown(validateInvoiceId("inv_1/cancel"));
    assertThrown(validateInvoiceId("inv_1?foo=bar"));
    assertThrown(new PaymosClient("pk_test\r\n", "sk_test"));
}
