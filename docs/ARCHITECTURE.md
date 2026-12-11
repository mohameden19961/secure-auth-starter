# Architecture

This document explains how the main parts of the Secure Auth API work together.

## High-level flow

```text
Client
  -> Express route (src/routes/auth.routes.js)
    -> validation middleware (Zod)
    -> controller (src/controllers/auth.controller.js)
      -> service (src/services/auth.service.js)
        -> password/token services
        -> MySQL (mysql2/promise)
      <- result
    <- JSON response (+ refresh cookie when applicable)
```

## Layers

### `src/config/`
- `environment.js`: loads env vars, applies safe defaults for tests, validates required config at startup (fails fast on missing/weak secrets).
- `database.js`: creates a MySQL connection pool (`mysql2/promise`), exposes `query/getConnection/pingDatabase/closePool`. Uses a separate DB name in tests (`DB_NAME_TEST`).

### `src/routes/`
- `auth.routes.js`: defines endpoints and per-route concerns (rate limiters, validation, auth guard, origin/CSRF guard). Routes are thin and delegate to controllers.

### `src/controllers/`
- `auth.controller.js`: HTTP boundary. Reads request data, calls auth service, sets/clears refresh cookie, returns consistent JSON responses. No SQL here.

### `src/services/`
- `password.service.js`: Argon2id hashing/verification (`argon2`), OWASP-minimum baseline params, password length guards. No plaintext/hash logging.
- `token.service.js`: signs/verifies short-lived JWT access tokens (HS256, issuer/audience) and generates opaque refresh tokens (crypto-random) + SHA-256 hashes for DB storage.
- `auth.service.js`: business logic. Register/login/logout/me and refresh-token rotation. Uses parameterized SQL and transactions (`SELECT ... FOR UPDATE`) for atomic rotation and reuse detection.

### `src/middleware/`
- `validate.js`: Zod schema validation; returns 400 with details.
- `authenticate.js`: Bearer access-token verification; attaches `req.user`. Also provides `requireRole(...)` for RBAC.
- `originGuard.js`: checks Origin/Referer for mutating cookie-auth requests (CSRF mitigation).
- `errorHandler.js` / `notFound.js`: consistent JSON errors, no secret leakage.

### `src/utils/`
- `asyncHandler.js`: forwards async errors to Express.
- `cookies.js`: sets/clears the HTTP-only refresh-token cookie with consistent options.
- `httpError.js`: small typed HTTP error.

### `src/app.js` / `src/server.js`
- `app.js`: wires middleware (helmet, CORS, JSON limits, cookie parser), health route, auth routes, error handlers.
- `server.js`: validates env, pings DB, starts server, graceful shutdown (closes HTTP + DB pool).

## Data model
- `users`: identity record (unique email, `password_hash`, role, active flag). Passwords never stored in plain text.
- `refresh_tokens`: stores only `token_hash` (SHA-256) of opaque refresh tokens, with `family_id`, `expires_at`, `revoked_at`, `replaced_by`. Supports rotation, revocation, and reuse detection.

## Key request flows

### Register
validate -> normalize email -> check duplicate -> Argon2id hash -> INSERT user -> 201 (public user).

### Login
validate -> lookup user -> verify Argon2id password -> reject inactive -> create refresh token record (hash stored) -> set HTTP-only cookie -> return access JWT + user.

### Refresh (rotation)
read cookie -> hash token -> transaction + row lock -> if missing/expired/revoked/reused: reject (reuse revokes whole family) -> insert new token -> revoke old + set `replaced_by` -> commit -> set new cookie -> return new access JWT.

### Logout / Logout-all
revoke presented token (logout) or all active tokens for user (logout-all) -> clear cookie.
