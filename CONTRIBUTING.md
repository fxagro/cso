# Contributing to CSO

Thanks for helping improve the SOC AI website security scanner!

## Ways to contribute

- Report bugs or false positives via GitHub Issues
- Add checks for headers, cookies or OWASP categories
- Improve the frontend UI or translations (`en` / `id`)
- Write tests or documentation

## Workflow

1. Fork the repo and create a branch: `git checkout -b feat/my-change`
2. Keep changes small and focused; one topic per pull request
3. Test locally (see below) before opening a PR
4. Open a pull request describing what changed and why

## Run locally

```
cd api
npm start            # http://127.0.0.1:3025
```

Serve `frontend/` with any static server, e.g. `npx serve frontend`.

Optional environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3025` | API port |
| `HOST` | `127.0.0.1` | API bind address |
| `REQUEST_TIMEOUT_MS` | `10000` | Timeout for fetching the scanned target |
| `OPENROUTER_API_KEY` | - | Enables LLM-assisted recommendations |
| `OPENROUTER_MODEL` | `meta-llama/llama-3.1-8b-instruct` | LLM model |

## Code style

- Plain Node.js, no framework required
- Keep the scanner passive: never exploit or attack the target
- Every finding needs a severity, an OWASP category and a concrete fix

## Security

Do not open public issues for vulnerabilities - see [SECURITY.md](SECURITY.md).
