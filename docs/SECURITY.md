# Security

This document describes the security controls implemented in this starter and the tradeoffs.

## Password storage (Argon2id)
- Passwords are hashed with **Argon2id** (`argon2` npm package), not encrypted.
- Parameters (OWASP minimum baseline): `memoryCost=19456` (19 MiB), `timeCost=2`, `parallelism=1`. Tune for your hardware/latency budget.
- A unique random salt is generated per password by the library and embedded in the encoded hash.
- Verification uses `argon2.verify()`; hashes are never compared with `===`.
- Plaintext passwords and hashes are never logged; password length is bounded.

## Access tokens (JWT)
- Short-lived access token (default 15m), signed with HS256.
- Claims are minimal (`sub`, `role`, `email`); no secrets/sensitive data in tokens.
- Verified with algorithm, issuer, and audience enforcement.
- Secret comes from `JWT_ACCESS_SECRET` (validated at startup; must be strong). Never hardcode or expose.

## Refresh tokens (opaque) + rotation
- Refresh tokens are **cryptographically random opaque** values (not JWTs), sent to the client only as an HTTP-only cookie.
- Only a **SHA-256 hash** of the refresh token is stored in MySQL (`refresh_tokens.token_hash`). Raw tokens are never stored.
- Each token belongs to a `family_id` and has `expires_at`, `revoked_at`, `replaced_by`.
- **Rotation**: on `/refresh`, the presented token is looked up (row lock), a new token is issued, the old token is revoked and linked via `replaced_by` (atomic transaction).
- **Reuse detection**: if a revoked/rotated token is presented again, the entire token family is revoked (protects against stolen-token replay).
- Concurrency: `SELECT ... FOR UPDATE` prevents two concurrent refreshes from rotating the same token successfully.
- Expired/invalid tokens are rejected safely.

## Cookies & CSRF
- Refresh token cookie: `HttpOnly`, `SameSite` (lax by default), `Secure` in production, scoped to `/api/auth`, limited lifetime.
- Because refresh uses cookies, mutating auth endpoints enforce a trusted **Origin/Referer** check (`originGuard`) against the configured CORS allowlist. Non-browser clients without Origin are allowed (CSRF is a browser risk).
- CORS is restricted to configured origins and supports credentials.
- Recommendation: keep `SameSite=lax` (or `strict`) when possible; `none` requires `Secure`. Adjust only with full understanding of your deployment.

## Transport & hardening
- Helmet for security headers; `x-powered-by` disabled.
- Rate limiting on register/login/refresh; JSON body size limit (10kb).
- Zod input validation; parameterized SQL everywhere (no string-built queries) to prevent SQL injection.
- Centralized error handler: generic messages for 5xx, no secret/stack leakage in production.
- Inactive accounts are denied.

## Secrets & configuration
- Secrets/DB credentials come from environment variables; `.env` is gitignored, `.env.example` contains no real secrets.
- Use a strong random `JWT_ACCESS_SECRET` per environment/project. Rotate on compromise.
- Use HTTPS in production (required for secure cookies).

## Operational notes / limitations
- Access tokens cannot be revoked before expiry (kept short by design); refresh tokens are revocable in DB.
- Rate limiting is in-memory (per process) — use a shared store for multi-instance deployments.
- Run `npm audit` and keep dependencies updated. Review before production.
- For production, use migrations instead of manual schema application as the project evolves.
