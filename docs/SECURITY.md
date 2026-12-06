# CloudLogger — Security & Privacy

- **Passwords:** Per-user salted PBKDF2-SHA256 (100,000 iterations). Legacy HMAC hashes upgrade transparently on login.
- **Sessions & Keys:** 30-day revocable sessions (`cl_sess_…`) stored SHA-256 hashed in D1; rotatable account API keys (`cl_live_…`); origin-locked browser keys (`cl_site_…`); server keys (`cl_srv_…`). Constant-time comparison (`timingSafeEqual`) on all tokens.
- **Privacy:** `actor` and `metadata.ip_address` are HMAC-SHA256 hashed before storage; `actor`/`ip_address` keys are stripped recursively from `payload`.
- **Rate Limiting & Alerts:** Cloudflare Rate Limiting (`AUTH_LIMITER`, `INGEST_LIMITER`) and atomic 30-minute cooldowns on Cloudflare Email Service alerts (`clogger@safespaceshub.com`).
- **XSS:** `public/index.html` renders all dynamic content via `textContent` and DOM builders (never `innerHTML`).

Security issues: `info@safespaceshub.com`.
