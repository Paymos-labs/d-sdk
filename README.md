# paymos-sdk (D Language)

Official [Paymos](https://paymos.io) Merchant API SDK for the **D programming language** (DUB).

Accept 4 stablecoins (**USDT, USDC, USD1, DAI**) and **gold-backed XAUT** across **13 mainnet networks** for deposits (11 networks for withdrawals; NEAR and Sui are deposit-only) into a unified merchant balance per asset, with no forced conversion, no rolling reserves, and HMAC-SHA256 signed requests and webhooks.

- Website: [paymos.io](https://paymos.io)
- API & SDK Documentation: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)

## Installation

Add `paymos-sdk` to your `dub.json`:

```json
{
  "dependencies": {
    "paymos-sdk": "~>1.0.1"
  }
}
```

## Quick Start

```d
import std.stdio;
import paymos;

void main()
{
    // Sandbox (pk_test_...) and Production (pk_live_...) share https://api.paymos.io
    auto client = new PaymosClient("pk_live_...", "sk_live_...");
    auto invoice = client.createInvoice(CreateInvoiceParams(
        projectId: "prj_001",
        amount: "49.50",
        currency: "USDT",
        externalOrderId: "order-1001",
        network: "TRC20"
    ));

    writeln("Checkout URL: ", invoice.paymentUrl);
}
```

## Webhook Verification

```d
import paymos.webhook;

bool valid = verifyWebhookSignature(webhookSecret, signatureHeader, rawBody);
```

## License

MIT — © 2026 Paymos Labs
