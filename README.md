# paymos-sdk (D Language)

Official [Paymos](https://paymos.io) Merchant API SDK for the **D programming language** (DUB).

Accept non-custodial **USDT, USDC, USD1, DAI, and gold-backed XAUT** across **13 blockchain networks** (TRON, Ethereum, Polygon, Arbitrum, Optimism, Base, BNB Smart Chain, Avalanche, Solana, TON, NEAR, Sui, Plasma) with 0% chargeback risk and HMAC-SHA256 verified webhooks.

- Website: [paymos.io](https://paymos.io)
- API & SDK Documentation: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)

## Installation

Add `paymos-sdk` to your `dub.json`:

```json
{
  "dependencies": {
    "paymos-sdk": "~>1.0.0"
  }
}
```

## Quick Start

```d
import std.stdio;
import paymos;

void main()
{
    auto client = new PaymosClient("pm_live_...", "secret_...");
    auto invoice = client.createInvoice(CreateInvoiceParams(
        projectId: "proj_001",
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
