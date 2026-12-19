# CSO - SOC AI Website Security Scanner

Passive website security scanner powering [soc.mytriv.com](https://soc.mytriv.com) by MyTriv.

Scans a public http/https site and reports what it exposes: TLS certificate,
security headers, cookie flags, mixed content, OWASP Top 10 (2021) mapping,
NIST CSF indicators and prioritized recommendations. No active exploitation.

## Structure

```
frontend/   static landing page + scanner UI (index.html, css/, js/)
api/        Node.js API (server.js) - POST /api/scan, GET /api/health
```

## API

- `GET /api/health` - service status and version
- `POST /api/scan` - body `{"url": "https://example.com", "lang": "en"}`

Rate limited per IP. Only public http/https targets on ports 80/443;
private, local and metadata addresses are blocked (SSRF protection).

## Run locally

```
cd api
npm start
```

Requires Node.js >= 20.

## License

TBD before public release.
