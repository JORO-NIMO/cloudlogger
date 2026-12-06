# CloudLogger

Free, open-source, privacy-first activity logging on Cloudflare (Workers, D1, Email Service, and Pages) by [Safe Spaces AI Innovation Hub](https://safespaceshub.com).

- **Live:** [cloudlogger.safespaceshub.com](https://cloudlogger.safespaceshub.com)
- **Repository:** [github.com/JORO-NIMO/cloudlogger](https://github.com/JORO-NIMO/cloudlogger)
- **License:** [MIT](LICENSE)

## Architecture

- **Dashboard:** `public/index.html` (plain HTML/JS, no build step)
- **API Worker:** `src/index.js`, `src/mcp.js`, `src/openapi.js`
- **Database:** `schema.sql` (Cloudflare D1)
- **Tests:** `test/logger.test.js` (`npm test` against real local D1 SQLite via Wrangler/Miniflare)

## Secrets

Set via `npx wrangler secret put <NAME>`:

- `HASHING_SECRET` — HMAC-SHA256 secret for `actor_hash` and `ip_hash`
- `CLIENT_API_TOKEN` — administrator key

## Deploy

```bash
npm install
npm test
npx wrangler d1 execute production-logger-db --remote --file=./schema.sql
npx wrangler email sending enable safespaceshub.com
npx wrangler deploy
npx wrangler pages deploy public --project-name=cloudlogger --branch=production
```
