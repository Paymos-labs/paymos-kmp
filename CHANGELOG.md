# Changelog

All notable changes to `io.paymos:paymos-kmp` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-14

### Added

- Initial Kotlin Multiplatform (`jvm` targeting JDK 17+ and `js` IR / Node.js) release of `io.paymos:paymos-kmp:1.0.0` with zero third-party runtime dependencies.
- Pure-Kotlin FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64 encoding, strict lowercase hex encoding/decoding, and constant-time equality in `PaymosCrypto`.
- Canonical RFC 3986 query serialization and `HMAC-SHA256` request signing (`Authorization` + `X-Request-Timestamp`, empty `bodyHash` on body-less requests) in `PaymosCanonical`.
- Hardened `X-Webhook-Signature` verification and event envelope parsing in `PaymosWebhook` with multi-secret rotation support and constant-time comparison across all secrets and signatures.
- Strict RFC 8259 JSON AST, parser, and serializer in `PaymosJson` (rejects duplicate keys, trailing data, leading zeros, unescaped control chars, lone surrogates, >64 nesting depth, >128-char numbers, and >1 MiB input).
- Base URL, path identifier, and hosted checkout URL validators in `PaymosSecurity`.
- Typed RFC 9457 Problem Details error hierarchy covering all canonical Merchant API status codes (`400`, `401`, `403`, `404`, `409`, `410`, `429`, `500`, `503`) plus `WebhookVerificationException`, `TransportException`, `PaginationException`, and `JsonParseException`.
- Canonical route builders, payload validators (including refund forbidden-field guards and invoice product items), and cursor pagination with repeated-cursor loop detection in `PaymosRoutes` / `PaymosPagination`.
- `AutoCloseable` JVM `PaymosClient` backed by `java.net.http.HttpClient` (`Redirect.NEVER`, daemon threads, 2 MiB bounded streaming reads, end-to-end slowloris deadline, canonical retry matrix with 60s capped `Retry-After`, and all 25 Merchant API operations).
- Cross-platform conformance suite pinning all 20 official vectors from `plugins/sdk-conformance/contract.json` on both JVM and Node.js, plus JDK crypto cross-checks and loopback `HttpServer` integration tests.
- Maven Central & `klibs.io` publication configuration emitting `kotlin-tooling-metadata.json`, `.module`, `.pom`, `-sources.jar`, and `-javadoc.jar` for `paymos-kmp`, `paymos-kmp-jvm`, and `paymos-kmp-js`.
