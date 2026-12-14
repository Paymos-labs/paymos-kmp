# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Security Architecture

`io.paymos:paymos-kmp` is engineered with zero third-party runtime dependencies and defense-in-depth controls:

- **Credential isolation**: API secrets are validated against control characters, zeroed in temporary signing buffers, and excluded from `toString()` outputs and exception messages.
- **Transport hardening (JVM)**: Enforces `https://` by default (loopback `http://` requires explicit `allowInsecureLocalhost = true`), sets `HttpClient.Redirect.NEVER` to prevent `Authorization` leakage on redirects, bounds response reads to 2 MiB by default (both `Content-Length` and chunked streams), and applies an end-to-end deadline across headers and streaming body reads to mitigate slowloris stalls.
- **Webhook hardening (JVM & JS)**: Strictly rejects whitespace/control characters without trimming, limits header length to 4096 bytes and 32 segments, rejects duplicate `t=` and any malformed `v1=` signature, performs overflow-safe replay window checks, and evaluates constant-time 32-byte digest comparisons across all configured secrets and `v1=` signatures without early exit.
- **Strict JSON parsing**: Rejects duplicate object keys, trailing tokens, leading-zero numbers, unescaped control characters, non-ASCII hex escapes, lone UTF-16 surrogates, nesting beyond depth 64, numbers over 128 characters, and payloads above 1 MiB.
- **URL & path validation**: Enforces strict path identifier constraints (rejecting `/`, `\`, `..`, `%`, `?`, `#`, whitespace, control chars, length > 128) and restricts hosted checkout redirects to `https://` on `paymos.io` / `*.paymos.io` with no port, no userinfo, and no traversal sequences.

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io**. Do not open public GitHub issues for undisclosed vulnerabilities.

Include:

- Affected SDK version and target (`jvm` or `js`).
- Minimal reproduction steps or proof-of-concept test vector.
- Estimated impact and any suggested remediation.

We acknowledge reports promptly and coordinate disclosure after a fix is published.
