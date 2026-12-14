# Paymos Kotlin Multiplatform SDK (`io.paymos:paymos-kmp`)

Official Kotlin Multiplatform (**JVM** and **JS**) SDK for the [Paymos](https://paymos.io) Merchant API — custodial crypto payments supporting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across 13 mainnet deposit networks (11 withdrawal networks; `NEAR` and `SUI` are deposit-only).

## Highlights

- **Zero third-party runtime dependencies** — pure Kotlin stdlib in `commonMain`, `jvmMain`, and `jsMain`.
- **Cross-platform cryptography (`commonMain`)** — pure-Kotlin FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, strict lowercase hex encoding/decoding, and constant-time digest equality.
- **Canonical request signing** — strict RFC 3986 query sorting/encoding, `Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp`, with empty `bodyHash` (`""`) on body-less requests.
- **Hardened `X-Webhook-Signature` verification** — constant-time verification across multiple secrets (zero-downtime rotation), overflow-safe replay window (`300s` default), strict header length/segment/hex enforcement, and strict RFC 8259 JSON parsing.
- **Resilient JVM HTTP client (`jvmMain`)** — `AutoCloseable` `PaymosClient` built on JDK 17+ `java.net.http.HttpClient` (`Redirect.NEVER`, daemon threads, streaming 2 MiB response cap, end-to-end slowloris deadline, safe retry matrix with capped `Retry-After`, cursor pagination with repeated-cursor loop detection, and all 25 Merchant API operations).
- **Single shared API host** — both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) use `https://api.paymos.io`.

## Installation

### Kotlin Multiplatform (`build.gradle.kts`)

```kotlin
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation("io.paymos:paymos-kmp:1.0.0")
        }
    }
}
```

### JVM-only (`build.gradle.kts`)

```kotlin
dependencies {
    implementation("io.paymos:paymos-kmp-jvm:1.0.0")
}
```

### Kotlin/JS (`build.gradle.kts`)

```kotlin
dependencies {
    implementation("io.paymos:paymos-kmp-js:1.0.0")
}
```

## Quick Start

### 1. Create an Invoice & Poll Status (JVM)

```kotlin
import io.paymos.kmp.CreateInvoiceRequest
import io.paymos.kmp.InvoiceProductItem
import io.paymos.kmp.PaymosClient
import io.paymos.kmp.PaymosSecurity

PaymosClient(
    apiKey = System.getenv("PAYMOS_PAYMENT_KEY"),     // pk_live_* or pk_test_*
    apiSecret = System.getenv("PAYMOS_PAYMENT_SECRET"),
).use { client ->
    val serverTime = client.system.time()
    println("Server time: ${serverTime.longOrNull("server_time")}")

    val invoice = client.invoices.create(
        CreateInvoiceRequest(
            projectId = "prj_1",
            amount = "47.00",
            currency = "USD",
            externalOrderId = "order-1001",
            products = listOf(
                InvoiceProductItem(
                    title = "Studio Pro",
                    description = "One-month access",
                    quantity = 2,
                    unitAmount = "24.50",
                ),
            ),
        ),
    )

    val paymentUrl = invoice.stringOrNull("payment_url")
    if (paymentUrl != null) {
        val safeUrl = PaymosSecurity.validateCheckoutUrl(paymentUrl)
        println("Hosted checkout: $safeUrl")
    }
}
```

### 2. Verify a Webhook (`commonMain` — JVM & JS)

Always pass the **exact raw UTF-8 request body** and the `X-Webhook-Signature` HTTP header:

```kotlin
import io.paymos.kmp.PaymosWebhook

val event = PaymosWebhook.verifyAndParse(
    secrets = listOf(currentSecret, previousSecret),
    header = requestHeaders["X-Webhook-Signature"] ?: "",
    rawBody = rawRequestBodyBytes,
    toleranceSeconds = 300L,
    nowEpochSeconds = currentUnixSeconds,
)

when (event.eventType) {
    "invoice.paid" -> {
        val invoiceId = event.data.stringOrNull("invoice_id")
        println("Paid invoice: $invoiceId")
    }
    "withdrawal.completed" -> {
        val withdrawalId = event.data.stringOrNull("withdrawal_id")
        println("Completed withdrawal/refund: $withdrawalId")
    }
}
```

### 3. Sign a Request on Any KMP Target (`commonMain` — JVM & JS)

```kotlin
import io.paymos.kmp.PaymosCanonical
import io.paymos.kmp.PaymosRoutes

val route = PaymosRoutes.listInvoices()
val headers = PaymosCanonical.signRequest(
    apiKey = "pk_test_key",
    apiSecret = "sk_test_secret",
    method = route.method,
    path = route.path,
    query = route.query,
    bodyBytes = ByteArray(0),
    timestamp = currentUnixSeconds,
)
// headers.authorization -> "HMAC-SHA256 pk_test_key:..."
// headers.timestamp     -> "1700000000"
```

## API Coverage

All canonical Merchant API routes on `https://api.paymos.io` are supported:

| Resource | Operations | Key Scope |
|---|---|---|
| `system` | `GET /v1/time` | Payment (`pk_*`) |
| `invoices` | `create`, `get`, `list`, `iterate`, `cancel`, `confirmPayment`, `simulatePayment` | Payment (`pk_*`) |
| `withdrawals` | `create`, `get`, `list`, `iterate`, `cancel`, `simulateCompletion` | Payout (`rk_*`) |
| `refunds` | `create`, `list`, `iterate`, `get`, `simulate` | Payment (`pk_*`) |
| `balances` | `GET /v1/balances` | Payout (`rk_*`) |
| `paymentChannels` | `create`, `get`, `list`, `iterate`, `block`, `unblock`, `simulateDeposit` | Payment (`pk_*`) |
| `paymentChannelDeposits` | `list` / `read`, `get` | Payment (`pk_*`) |

## Error Handling

Non-2xx responses parse RFC 9457 Problem Details into concrete `PaymosApiException` subclasses:

- `400` -> `ValidationException` (`kind = "validation"`)
- `401` -> `AuthenticationException` (`kind = "authentication"`)
- `403` -> `PermissionException` (`kind = "permission"`, subtype of `AuthenticationException`)
- `404` -> `NotFoundException` (`kind = "not_found"`)
- `409` -> `ConflictException` (`kind = "conflict"`)
- `410` -> `GoneException` (`kind = "gone"`)
- `429` -> `RateLimitException` (`kind = "rate_limit"`)
- `500` (and other `5xx`) -> `ServerException` (`kind = "server"`)
- `503` -> `UnavailableException` (`kind = "unavailable"`, subtype of `ServerException`)

Additional typed exceptions: `WebhookVerificationException`, `TransportException`, `PaginationException`, `JsonParseException`.

## Pricing & Product Notes

- Custodial processing model with unified double-entry merchant balances per asset.
- Incoming processing fee: 1.0% standard per settled incoming transfer (reduced down to 0.3% on request for high-volume merchants); withdrawals carry no Paymos withdrawal commission (network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- Supported assets: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`. See [Supported Currencies](https://paymos.io/docs/supported-currencies).

## Documentation

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Error Codes](https://paymos.io/docs/errors/codes)
- [Sandbox Testing](https://paymos.io/docs/testing)

## License

MIT — see [LICENSE](LICENSE).
