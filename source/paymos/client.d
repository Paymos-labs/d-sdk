module paymos.client;

import std.algorithm : canFind;
import std.base64 : Base64;
import std.conv : to;
import std.datetime.systime : Clock;
import std.digest.hmac : hmac;
import std.digest.sha : SHA256;
import std.exception : enforce;
import std.json : JSONValue, parseJSON;
import std.net.curl : HTTP, HTTPStatusException;
import std.string : strip, toUpper;

/// Default Paymos Merchant API base URL.
enum string DEFAULT_BASE_URL = "https://api.paymos.io";

/// Supported canonical Paymos mainnet deposit networks.
enum string[] SUPPORTED_NETWORKS = [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM",
    "OPTIMISM", "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
];

/// Input parameters for creating a hosted Paymos stablecoin invoice.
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

/// Build the Paymos v1 canonical string-to-sign for API requests.
string buildStringToSign(long timestamp, string method, string path, string query, string bodyContent) pure @safe
{
    return timestamp.to!string ~ "\n" ~ method ~ "\n" ~ path ~ "\n" ~ query ~ "\n" ~ bodyContent;
}

/// Compute the Paymos API HMAC-SHA256 Base64 signature header value.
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
    return "Paymos " ~ apiKey ~ ":" ~ sig;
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

    /// Create a hosted stablecoin invoice (`POST /v1/invoices`).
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
        auto authHeader = computeAuthorizationHeader(apiKey, apiSecret, ts, method, path, query, bodyContent);

        auto url = baseUrl ~ path;
        if (query.length > 0)
        {
            url ~= "?" ~ query;
        }

        string responseBody;
        auto http = HTTP(url);
        http.addRequestHeader("Authorization", authHeader);
        http.addRequestHeader("X-Paymos-Timestamp", ts.to!string);
        http.addRequestHeader("Accept", "application/json");
        if (method == "POST")
        {
            http.method = HTTP.Method.post;
            http.addRequestHeader("Content-Type", "application/json");
            http.setPostData(bodyContent, "application/json");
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
    auto header = computeAuthorizationHeader("pk_test", "sk_test", 1700000000, "GET", "/v1/system/time");
    assert(header.length > "Paymos pk_test:".length);
    assert(header[0 .. 15] == "Paymos pk_test:");

    auto parsed = PaymosClient.parseInvoiceResponse(parseJSON(
        `{"invoice_id":"inv_d_1","payment_url":"https://checkout.paymos.io/inv_d_1","status":"awaiting_client"}`
    ));
    assert(parsed.invoiceId == "inv_d_1");
    assert(parsed.paymentUrl == "https://checkout.paymos.io/inv_d_1");
    assert(parsed.status == "awaiting_client");
}
