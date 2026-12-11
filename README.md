# Secure Auth API

A production-style Authentication REST API built with **Node.js, Express, and MySQL**. It implements secure password storage with **Argon2id**, short-lived **JWT access tokens**, and **opaque refresh tokens** with rotation, reuse detection, and revocation.

## Features
- User registration and login
- Argon2id password hashing (OWASP minimum parameters as baseline)
- Short-lived JWT access tokens (Bearer, `iss`/`aud`/algorithm validated)
- Opaque refresh tokens (crypto-random), stored in DB as SHA-256 hashes only
- Refresh-token rotation with reuse detection (revokes the token family)
- Logout (current session) and logout-all (all sessions)
- `GET /api/auth/me` protected endpoint
- Zod request validation
- Helmet security headers, CORS allowlist, rate limiting
- HTTP-only cookie for refresh token + Origin/Referer CSRF guard for cookie-auth endpoints
- Parameterized SQL (`mysql2/promise`) — no string-built queries
- Centralized error handling, no secrets/passwords in logs
- Automated tests (`node:test` + `supertest`) against a separate test database

## Tech stack
- Node.js (CommonJS), Express.js
- MySQL + `mysql2/promise`
- `argon2` (Argon2id)
- `jsonwebtoken`
- `zod`, `helmet`, `express-rate-limit`, `cookie-parser`, `cors`, `dotenv`

## Project structure
```text
src/
  config/        database.js, environment.js
  controllers/   auth.controller.js
  services/      auth.service.js, password.service.js, token.service.js
  middleware/    authenticate.js, validate.js, errorHandler.js, notFound.js, originGuard.js
  routes/        auth.routes.js
  validators/    auth.validator.js
  utils/         asyncHandler.js, cookies.js, httpError.js
  app.js         Express app (middleware + routes)
  server.js      Startup, DB ping, graceful shutdown
database/
  schema.sql     MySQL schema (users, refresh_tokens)
tests/
  auth.test.js   Automated API tests
docs/
  API.md, ARCHITECTURE.md, SECURITY.md
.env.example
```

## Prerequisites
- Node.js >= 18
- MySQL 8+ (or compatible) running locally

## Setup

1. **Install dependencies**
   ```bash
   npm install
   ```

2. **Create the database and tables** (development DB):
   ```bash
   mysql -u root -p < database/schema.sql
   ```
   This creates `secure_auth` and the required tables. The app expects the schema to exist.

3. **Configure environment**
   Copy `.env.example` to `.env` and set real values (a working `.env` is already present in this workspace for local dev; rotate secrets for any real deployment):
   ```env
   NODE_ENV=development
   PORT=3000
   DB_HOST=localhost
   DB_PORT=3306
   DB_USER=root
   DB_PASSWORD=your_password
   DB_NAME=secure_auth

   # Generate a strong secret:
   # node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
   JWT_ACCESS_SECRET=<64+ char random hex>
   JWT_ACCESS_EXPIRES_IN=15m
   JWT_ISSUER=secure-auth-api
   JWT_AUDIENCE=secure-auth-client

   REFRESH_TOKEN_EXPIRES_DAYS=7

   FRONTEND_URL=http://localhost:5173
   CORS_ORIGINS=http://localhost:5173
   COOKIE_SECURE=false      # set true in production (HTTPS)
   COOKIE_SAMESITE=lax      # lax|strict|none (none requires Secure)
   DB_NAME_TEST=secure_auth_test
   ```
   Notes:
   - `JWT_ACCESS_SECRET` is required (min 32 chars). The server fails fast if missing/weak.
   - Never commit `.env`.

4. **Run**
   ```bash
   npm run dev    # nodemon
   # or
   npm start
   ```
   Server: `http://localhost:3000` (health: `GET /api/health`).

## API endpoints

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/register` | No | Register a new user |
| POST | `/api/auth/login` | No | Login; returns access token + sets refresh cookie |
| POST | `/api/auth/refresh` | Refresh cookie | Rotate refresh token and issue new access token |
| POST | `/api/auth/logout` | Refresh cookie | Revoke current refresh token and clear cookie |
| POST | `/api/auth/logout-all` | Bearer access token | Revoke all user refresh tokens |
| GET  | `/api/auth/me` | Bearer access token | Current user profile |
| GET  | `/api/health` | No | Health check |

Full request/response examples: [`docs/API.md`](docs/API.md).

## Authentication flow (summary)
1. **Register**: validate input → hash password with Argon2id → store user (never return hash).
2. **Login**: validate → generic error on bad email/password → verify Argon2id hash → reject inactive → issue JWT access token (JSON) + opaque refresh token (HTTP-only cookie, hash stored in DB).
3. **Access protected routes**: `Authorization: Bearer <accessToken>`; middleware verifies signature/claims/expiry.
4. **Refresh**: read refresh cookie → hash → lookup (row-locked) → reject invalid/expired/revoked; detect reuse (revokes whole token family) → rotate (insert new, revoke old, link `replaced_by`) in a transaction → set new cookie + return new access token.
5. **Logout**: revoke presented refresh token, clear cookie. **Logout-all**: revoke all active tokens for the authenticated user.

## Security mechanisms
- Argon2id (`memoryCost=19456`, `timeCost=2`, `parallelism=1`) with per-password random salt (library-generated).
- Passwords never stored/logged; generic login errors (no user enumeration).
- Access tokens: short-lived JWT, HS256, `iss`/`aud`/`exp` validated.
- Refresh tokens: opaque random (48 bytes), SHA-256 hash stored, rotation + `replaced_by` chain, reuse detection revokes family, DB row lock prevents concurrent double-rotation.
- HTTP-only, SameSite, Secure (prod) cookie scoped to `/api/auth`; Origin/Referer validation on mutating auth routes (CSRF mitigation).
- Helmet, CORS allowlist with credentials, rate limiting (login/register/refresh), body size limit (10kb), Zod validation, parameterized SQL.
- No secrets in git (`.env` ignored). See [`docs/SECURITY.md`](docs/SECURITY.md).

## Testing
Tests run against a **separate** MySQL database (`DB_NAME_TEST`, default `secure_auth_test`) and reset tables between tests. They never touch the dev DB.

```bash
# ensure test DB exists (schema is created automatically by the test setup)
mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS secure_auth_test;"

npm test
```

Covered: register success/duplicate/invalid email/weak password; login success/wrong password/unknown email/inactive; access token valid/invalid/expired; refresh rotation/expired/invalid/missing; reuse detection + family revocation; logout/logout-all; unauthorized access; SQL injection attempt; malformed auth header.

## Common errors / troubleshooting
- **`Missing required environment variable: JWT_ACCESS_SECRET`**: set a strong secret in `.env`.
- **`ER_ACCESS_DENIED_ERROR` / DB connect errors**: check `DB_*` values and that MySQL is running; ensure DB exists (`schema.sql`).
- **`EADDRINUSE` on port 3000**: change `PORT` in `.env` or stop the conflicting process.
- **Refresh returns 401 `REFRESH_TOKEN_MISSING`**: client must send cookies (`credentials: 'include'` / axios `withCredentials: true`) and call from an allowed Origin.
- **CORS/origin errors**: set `CORS_ORIGINS`/`FRONTEND_URL` to your frontend origin.
- **`COOKIE_SAMESITE='none' requires COOKIE_SECURE=true`**: required by browsers for cross-site cookies.

## Documentation
- [`docs/API.md`](docs/API.md) — endpoint request/response examples
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — component responsibilities & flow
- [`docs/SECURITY.md`](docs/SECURITY.md) — security model and tradeoffs
