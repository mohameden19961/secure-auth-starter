# API Documentation

Base URL: `http://localhost:3000`

All responses are JSON with a consistent shape:

Success:
```json
{ "success": true, "message": "...", "data": { } }
```

Error:
```json
{ "success": false, "error": { "code": "ERROR_CODE", "message": "...", "details": [] } }
```

`details` is present only for validation errors (400).

## Auth endpoints

### POST `/api/auth/register`
Create a new user.

**Body**
```json
{ "email": "user@example.com", "password": "Password123!" }
```
- `email`: valid email, max 255 (normalized to lowercase)
- `password`: 8-128 characters

**201 Created**
```json
{
  "success": true,
  "message": "User registered successfully",
  "data": {
    "user": {
      "id": 1,
      "email": "user@example.com",
      "role": "user",
      "isActive": true,
      "createdAt": "2026-01-01 12:00:00",
      "updatedAt": "2026-01-01 12:00:00"
    }
  }
}
```

**Errors**: `400 VALIDATION_ERROR`, `409 EMAIL_ALREADY_EXISTS`.

---

### POST `/api/auth/login`
Authenticate a user. Returns an access token and sets a `refreshToken` HTTP-only cookie.

**Body**
```json
{ "email": "user@example.com", "password": "Password123!" }
```

**200 OK**
```json
{
  "success": true,
  "message": "Login successful",
  "data": {
    "user": { "id": 1, "email": "user@example.com", "role": "user", "isActive": true, "createdAt": "...", "updatedAt": "..." },
    "accessToken": "<jwt>",
    "tokenType": "Bearer",
    "expiresIn": "15m"
  }
}
```
**Set-Cookie**: `refreshToken=<opaque>; HttpOnly; Secure?; SameSite=Lax; Path=/api/auth; Max-Age=...`

**Errors**:
- `400 VALIDATION_ERROR`
- `401 INVALID_CREDENTIALS` — generic "Invalid email or password" (unknown email or wrong password)
- `403 ACCOUNT_DISABLED`

---

### POST `/api/auth/refresh`
Rotate the refresh token (cookie-based) and return a new access token.

**Request**: no body; must include the `refreshToken` cookie (browser: `credentials: 'include'`).

**200 OK**
```json
{
  "success": true,
  "message": "Token refreshed successfully",
  "data": {
    "accessToken": "<new-jwt>",
    "tokenType": "Bearer",
    "expiresIn": "15m"
  }
}
```
**Set-Cookie**: new `refreshToken` (rotated).

**Errors**:
- `401 REFRESH_TOKEN_MISSING`
- `401 REFRESH_TOKEN_INVALID`
- `401 REFRESH_TOKEN_EXPIRED`
- `401 REFRESH_TOKEN_REUSE_DETECTED` (presented token was already rotated/revoked; the whole token family is revoked)
- `403 ACCOUNT_DISABLED`
- `403 ORIGIN_NOT_ALLOWED` (untrusted Origin/Referer on a cookie-authenticated request)

---

### POST `/api/auth/logout`
Revoke the current refresh token and clear the cookie. Idempotent.

**Request**: refresh token cookie (if any).

**200 OK**
```json
{ "success": true, "message": "Logged out successfully" }
```

---

### POST `/api/auth/logout-all`
Revoke **all** active refresh tokens for the authenticated user (all sessions).

**Headers**
```
Authorization: Bearer <accessToken>
```

**200 OK**
```json
{ "success": true, "message": "All sessions have been logged out" }
```
Also clears the current refresh cookie.

**Errors**: `401 UNAUTHORIZED` / `ACCESS_TOKEN_EXPIRED` / `ACCESS_TOKEN_INVALID`.

---

### GET `/api/auth/me`
Return the authenticated user's profile.

**Headers**
```
Authorization: Bearer <accessToken>
```

**200 OK**
```json
{
  "success": true,
  "data": {
    "user": {
      "id": 1,
      "email": "user@example.com",
      "role": "user",
      "isActive": true,
      "createdAt": "2026-01-01 12:00:00",
      "updatedAt": "2026-01-01 12:00:00"
    }
  }
}
```

**Errors**: `401` (missing/invalid/expired token), `403 ACCOUNT_DISABLED`, `404 USER_NOT_FOUND`.

---

### GET `/api/health`
**200 OK**
```json
{ "success": true, "data": { "status": "ok", "timestamp": "2026-01-01T12:00:00.000Z" } }
```

## Auth header format
```
Authorization: Bearer <accessToken>
```

## Rate limiting
- Register: 10 / hour / IP
- Login: 10 / 15 min / IP
- Refresh: 20 / 15 min / IP
- Exceeded: `429` with `RATE_LIMIT_EXCEEDED`.

## Notes for browser clients
- Send credentials on auth requests (`fetch(..., { credentials: 'include' })` or Axios `withCredentials: true`).
- Store the access token in memory (not localStorage). Use `/api/auth/refresh` to obtain a new one when it expires.
- The refresh token is not readable by JavaScript (HTTP-only cookie).
