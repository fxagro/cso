# CSO - SOC AI Website Security Scanner

Passive website security scanner powering [soc.mytriv.com](https://soc.mytriv.com) by [MyTriv](https://mytriv.com).

Scans a public http/https site and reports what it exposes to the world: TLS
certificate, security headers, cookie flags, mixed content, OWASP Top 10 (2021)
mapping, NIST CSF indicators and prioritized recommendations.
**No signup, no active exploitation - it only looks at what is already public.**

## Features

- TLS & certificate inspection (protocol, chain, expiry, issuer)
- Security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy and more
- Cookie flags: Secure, HttpOnly, SameSite
- Content checks: mixed content, insecure form actions, password fields over HTTP
- OWASP Top 10 (2021) mapping for every finding
- NIST CSF surface-level indicators
- Prioritized recommendations, optionally LLM-assisted
- SSRF protection: private, local and metadata addresses are blocked
- JSON report download

## Structure

```
frontend/   static landing page + scanner UI (index.html, css/, js/)
api/        Node.js API (server.js) - POST /api/scan, GET /api/health
```

## API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Service status and version |
| `POST` | `/api/scan` | Run a passive scan |

```bash
curl -X POST https://soc.mytriv.com/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com","lang":"en"}'
```

Rate limited per IP. Only public http/https targets on ports 80/443 are allowed.

## Run locally

```
cd api
npm start
```

Requires Node.js >= 20. Serve `frontend/` with any static file server.

## Contributing

Pull requests are welcome - see [CONTRIBUTING.md](CONTRIBUTING.md).
For security issues, read [SECURITY.md](SECURITY.md) first.

## License

[MIT](LICENSE) © 2026 fxagro
