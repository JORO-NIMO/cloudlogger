# CloudLogger — Deployment & Operations

Runs on Cloudflare Workers, D1, Email Service, Rate Limiting, and Pages.

## Database

```bash
# New database (idempotent)
npx wrangler d1 execute production-logger-db --remote --file=./schema.sql

# Existing databases: apply migrations in order
npx wrangler d1 execute production-logger-db --remote --file=./migrations/0002_site_verification.sql
npx wrangler d1 execute production-logger-db --remote --file=./migrations/0004_hardening_and_features.sql
```

## Cloudflare Email Service (`clogger@safespaceshub.com`)

```bash
npx wrangler email sending enable safespaceshub.com
npx wrangler email sending list
```

## Secrets

```bash
npx wrangler secret put HASHING_SECRET
npx wrangler secret put CLIENT_API_TOKEN
```

## Deploy

```bash
npm test
npx wrangler deploy --dry-run
npx wrangler deploy
npx wrangler pages deploy public --project-name=cloudlogger --branch=production
```
