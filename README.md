# MCP API, Webhook, SSL & Security-Header Auditor

Sub-second, pure Node.js Apify Actor and **MCP-ready tool** built for AI coding agents (Cursor, Claude Code, DevOps workflows) and engineering teams who need instant pre-flight verification of APIs, webhooks, and freshly deployed endpoints—without spinning up slow headless browsers.

Returns a crisp, agent-optimized **`< 2 KB` diagnostic JSON** per URL with actionable `issues[]`, `recommendedFixes[]`, and a composite `healthScore` (`0–100`).

---

## Why AI Agents & Developers Use This Tool

- **Zero Headless Browser Bloat**: Pure `node:tls`, `node:dns/promises`, and `fetch` execution. Sub-second latency and minimal compute footprint.
- **Complete Pre-Flight Diagnostics in One Call**:
  - **HTTP & Redirect Chain**: Status code, latency (`latencyMs`), manual redirect following with loop & max-hop detection.
  - **TLS Certificate Inspection**: Chain validity, SAN/hostname verification, issuer, subject, `validTo`, `daysUntilExpiry`, protocol (`TLSv1.2`/`TLSv1.3`), cipher, and expiry/downgrade alerts.
  - **DNS Resolution**: `A` and `AAAA` records plus `resolvedInMs`.
  - **CORS Preflight Probe**: Sends `OPTIONS` with your origin and validates `Access-Control-*` headers, flagging dangerous wildcard + credentials misconfigurations.
  - **Security-Header Grading (`A+` to `F`)**: Scores `Strict-Transport-Security`, `Content-Security-Policy` (including `frame-ancestors`), `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
  - **JSON / OpenAPI Health**: Bounded 16 KB check confirming valid JSON syntax when `Content-Type` indicates JSON.
- **Strict Built-In SSRF Protection**: Blocks private RFC1918 IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), loopback (`127.0.0.0/8`, `::1`, `localhost`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:a9fe:a9fe`), cloud metadata (`169.254.169.254`, `metadata.google.internal`), DNS rebinding, and cross-host redirects to blocked IPs.

---

## Pricing (Pay-Per-Event)

| Event | Price | When Charged |
| --- | --- | --- |
| `endpoint-audited` | **$0.01 / URL** | Charged once per audited public URL. SSRF-blocked and malformed URLs are **never charged**. |

---

## Input Example

```json
{
  "urls": [
    "https://api.github.com"
  ],
  "timeoutMs": 8000,
  "maxRedirects": 5,
  "checkCors": true,
  "corsOrigin": "https://app.example.com",
  "checkDns": true,
  "checkTls": true,
  "checkJsonHealth": true,
  "concurrency": 5
}
```

---

## Output Example (`< 2 KB` per URL)

```json
{
  "url": "https://api.github.com",
  "finalUrl": "https://api.github.com/",
  "statusCode": 200,
  "latencyMs": 148,
  "redirectChain": [],
  "tls": {
    "valid": true,
    "issuer": "Sectigo Limited",
    "subject": "*.github.com",
    "validTo": "2027-03-14T23:59:59.000Z",
    "daysUntilExpiry": 79,
    "protocol": "TLSv1.3",
    "cipher": "TLS_AES_128_GCM_SHA256"
  },
  "dns": {
    "aRecords": ["140.82.121.6"],
    "aaaaRecords": [],
    "resolvedInMs": 16
  },
  "cors": {
    "allowOrigin": "*",
    "allowMethods": "GET, POST, PATCH, PUT, DELETE",
    "allowHeaders": "Authorization, Content-Type",
    "credentialsAllowed": false,
    "corsReady": true
  },
  "securityHeaders": {
    "hsts": "max-age=31536000; includeSubdomains; preload",
    "csp": "default-src 'none'",
    "xFrameOptions": "deny",
    "xContentTypeOptions": "nosniff",
    "referrerPolicy": "origin-when-cross-origin, strict-origin-when-cross-origin",
    "grade": "A+"
  },
  "jsonReady": true,
  "healthScore": 100,
  "issues": [],
  "recommendedFixes": [],
  "auditedAt": "2026-12-25T14:50:00.000Z"
}
```

---

## Using as an MCP Tool

Add this Actor to your Apify MCP Server configuration so Cursor, Claude Code, or any MCP-compatible agent can invoke `mcp-endpoint-auditor` directly after deployments or before integrating third-party webhooks/APIs.

---

## Local Development & Testing

Zero external dependencies are required to run syntax checks or unit/integration tests:

```bash
npm run check
npm test
```

To run locally without Apify Cloud:

```bash
node src/main.mjs --local --input ./input.json
```

---

## License

MIT
