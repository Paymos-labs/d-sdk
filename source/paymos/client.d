module paymos.client;

import std.algorithm : canFind;
import std.base64 : Base64;
import std.conv : to;
import std.datetime.systime : Clock;
import std.digest : toHexString, LetterCase;
import std.digest.hmac : hmac;
import std.digest.sha : SHA256, sha256Of;
import std.exception : enforce;
import std.json : JSONValue, parseJSON;
import std.net.curl : HTTP;
import std.string : strip, toUpper;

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
        this.apiKey = apiKey.strip();
        this.apiSecret = apiSecret.strip();
        this.baseUrl = baseUrl.strip();
        while (this.baseUrl.length > 0 && this.baseUrl[$ - 1] == '/')
        {
            this.baseUrl = this.baseUrl[0 .. $ - 1];
        }
        enforce(this.apiKey.length > 0 && this.apiSecret.length > 0, "PaymosClient requires non-empty apiKey and apiSecret.");
        if (this.baseUrl.length == 0)
        {
            this.baseUrl = DEFAULT_BASE_URL;
        }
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
        enforce(invoiceId.strip().length > 0, "invoiceId is required.");
        auto jsonRes = request("GET", "/v1/invoices/" ~ invoiceId.strip(), "", "");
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
}
