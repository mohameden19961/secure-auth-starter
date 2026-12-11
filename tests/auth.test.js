process.env.NODE_ENV = "test";
// Ensure tests never point at the dev DB even if a shell exported DB_NAME.
process.env.DB_NAME = process.env.DB_NAME_TEST || "secure_auth_test";

const path = require("path");
require("dotenv").config({ path: path.resolve(__dirname, "../.env") });

const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");
const mysql = require("mysql2/promise");

const { app } = require("../src/app");
const { env } = require("../src/config/environment");
const { closePool, getPool } = require("../src/config/database");
const { hashToken } = require("../src/services/token.service");

const TEST_DB = process.env.DB_NAME_TEST || "secure_auth_test";

function uniqueEmail(prefix = "user") {
  return `${prefix}+${Date.now()}${Math.random().toString(16).slice(2)}@example.com`;
}

async function createAdminConnection() {
  return mysql.createConnection({
    host: env.db.host,
    port: env.db.port,
    user: env.db.user,
    password: env.db.password,
    multipleStatements: true,
  });
}

async function setupDatabase() {
  const admin = await createAdminConnection();
  try {
    await admin.query(
      `CREATE DATABASE IF NOT EXISTS \`${TEST_DB}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`
    );
    await admin.query(`USE \`${TEST_DB}\``);
    await admin.query("DROP TABLE IF EXISTS refresh_tokens");
    await admin.query("DROP TABLE IF EXISTS users");
    await admin.query(`
      CREATE TABLE users (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        email VARCHAR(255) NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(30) NOT NULL DEFAULT 'user',
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (id),
        UNIQUE KEY uq_users_email (email),
        KEY idx_users_role (role)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
    `);
    await admin.query(`
      CREATE TABLE refresh_tokens (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        user_id BIGINT UNSIGNED NOT NULL,
        token_hash CHAR(64) NOT NULL,
        family_id CHAR(36) NOT NULL,
        expires_at DATETIME NOT NULL,
        revoked_at DATETIME NULL,
        replaced_by BIGINT UNSIGNED NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (id),
        UNIQUE KEY uq_refresh_tokens_token_hash (token_hash),
        KEY idx_refresh_tokens_user_id (user_id),
        KEY idx_refresh_tokens_family_id (family_id),
        KEY idx_refresh_tokens_expires_at (expires_at),
        KEY idx_refresh_tokens_replaced_by (replaced_by),
        CONSTRAINT fk_refresh_tokens_user
          FOREIGN KEY (user_id) REFERENCES users(id)
          ON DELETE CASCADE,
        CONSTRAINT fk_refresh_tokens_replaced_by
          FOREIGN KEY (replaced_by) REFERENCES refresh_tokens(id)
          ON DELETE SET NULL
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
    `);
  } finally {
    await admin.end();
  }
}

async function resetTables() {
  const pool = getPool();
  await pool.query("DELETE FROM refresh_tokens");
  await pool.query("DELETE FROM users");
}

async function getUserByEmail(email) {
  const pool = getPool();
  const [rows] = await pool.execute(
    "SELECT * FROM users WHERE email = ? LIMIT 1",
    [email.toLowerCase()]
  );
  return rows[0] || null;
}

async function setUserInactive(email) {
  const pool = getPool();
  await pool.execute("UPDATE users SET is_active = FALSE WHERE email = ?", [
    email.toLowerCase(),
  ]);
}

function getCookie(res, name) {
  const cookies = res.headers["set-cookie"] || [];
  return cookies.find((c) => c.startsWith(`${name}=`));
}

function getCookieValue(res, name) {
  const cookie = getCookie(res, name);
  if (!cookie) return undefined;
  const pair = cookie.split(";")[0];
  return pair.slice(name.length + 1);
}

test.before(async () => {
  await setupDatabase();
});

test.beforeEach(async () => {
  await resetTables();
});

test.after(async () => {
  await closePool();
});

test("GET /api/health returns ok", async () => {
  const res = await request(app).get("/api/health");
  assert.equal(res.status, 200);
  assert.equal(res.body.success, true);
  assert.equal(res.body.data.status, "ok");
});

test("POST /api/auth/register creates a user (no password hash leaked)", async () => {
  const email = uniqueEmail("register");
  const res = await request(app)
    .post("/api/auth/register")
    .send({ email, password: "Password123!" });

  assert.equal(res.status, 201);
  assert.equal(res.body.success, true);
  assert.equal(res.body.data.user.email, email.toLowerCase());
  assert.equal(res.body.data.user.role, "user");
  assert.ok(!("password_hash" in res.body.data.user));
  assert.ok(!("passwordHash" in res.body.data.user));
  assert.ok(!("password" in res.body.data.user));

  const dbUser = await getUserByEmail(email);
  assert.ok(dbUser);
  assert.match(dbUser.password_hash, /^\$argon2id\$/);
  assert.notEqual(dbUser.password_hash, "Password123!");
});

test("POST /api/auth/register rejects duplicate email", async () => {
  const email = uniqueEmail("dupe");
  const first = await request(app)
    .post("/api/auth/register")
    .send({ email, password: "Password123!" });
  assert.equal(first.status, 201);

  const second = await request(app)
    .post("/api/auth/register")
    .send({ email, password: "Password123!" });
  assert.equal(second.status, 409);
  assert.equal(second.body.success, false);
  assert.equal(second.body.error.code, "EMAIL_ALREADY_EXISTS");
});

test("POST /api/auth/register rejects invalid email", async () => {
  const res = await request(app)
    .post("/api/auth/register")
    .send({ email: "not-an-email", password: "Password123!" });
  assert.equal(res.status, 400);
  assert.equal(res.body.error.code, "VALIDATION_ERROR");
});

test("POST /api/auth/register rejects weak/short password", async () => {
  const res = await request(app)
    .post("/api/auth/register")
    .send({ email: uniqueEmail("weak"), password: "short" });
  assert.equal(res.status, 400);
  assert.equal(res.body.error.code, "VALIDATION_ERROR");
});

test("POST /api/auth/login succeeds and sets refresh cookie + returns access token", async () => {
  const email = uniqueEmail("login");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });

  const res = await request(app).post("/api/auth/login").send({ email, password });
  assert.equal(res.status, 200);
  assert.equal(res.body.success, true);
  assert.equal(res.body.data.user.email, email.toLowerCase());
  assert.equal(typeof res.body.data.accessToken, "string");
  assert.equal(res.body.data.tokenType, "Bearer");

  const refreshCookie = getCookie(res, "refreshToken");
  assert.ok(refreshCookie, "refreshToken cookie should be set");
  assert.match(refreshCookie, /HttpOnly/i);
  assert.match(refreshCookie, /Path=\/api\/auth/i);
  assert.match(refreshCookie, /SameSite=/i);
});

test("POST /api/auth/login rejects incorrect password with generic error", async () => {
  const email = uniqueEmail("badpass");
  await request(app).post("/api/auth/register").send({ email, password: "Password123!" });

  const res = await request(app)
    .post("/api/auth/login")
    .send({ email, password: "WrongPassword123!" });
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "INVALID_CREDENTIALS");
  assert.equal(res.body.error.message, "Invalid email or password");
});

test("POST /api/auth/login rejects unknown email with same generic error", async () => {
  const res = await request(app)
    .post("/api/auth/login")
    .send({ email: "nobody@example.com", password: "Password123!" });
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "INVALID_CREDENTIALS");
  assert.equal(res.body.error.message, "Invalid email or password");
});

test("POST /api/auth/login rejects inactive account", async () => {
  const email = uniqueEmail("inactive");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });
  await setUserInactive(email);

  const res = await request(app).post("/api/auth/login").send({ email, password });
  assert.equal(res.status, 403);
  assert.equal(res.body.error.code, "ACCOUNT_DISABLED");
});

test("GET /api/auth/me returns current user with valid access token", async () => {
  const email = uniqueEmail("me");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });
  const login = await request(app).post("/api/auth/login").send({ email, password });
  const token = login.body.data.accessToken;

  const res = await request(app)
    .get("/api/auth/me")
    .set("Authorization", `Bearer ${token}`);

  assert.equal(res.status, 200);
  assert.equal(res.body.success, true);
  assert.equal(res.body.data.user.email, email.toLowerCase());
  assert.ok(!("password_hash" in res.body.data.user));
});

test("GET /api/auth/me rejects missing token", async () => {
  const res = await request(app).get("/api/auth/me");
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "UNAUTHORIZED");
});

test("GET /api/auth/me rejects invalid token", async () => {
  const res = await request(app)
    .get("/api/auth/me")
    .set("Authorization", "Bearer not-a-real-token");
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "ACCESS_TOKEN_INVALID");
});

test("POST /api/auth/refresh rotates refresh token and returns new access token", async () => {
  const email = uniqueEmail("refresh");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });
  const agent = request.agent(app);

  const login = await agent.post("/api/auth/login").send({ email, password });
  assert.equal(login.status, 200);
  const oldRefresh = getCookieValue(login, "refreshToken");
  assert.ok(oldRefresh);

  const refreshed = await agent.post("/api/auth/refresh").send();
  assert.equal(refreshed.status, 200);
  assert.equal(refreshed.body.success, true);
  assert.equal(typeof refreshed.body.data.accessToken, "string");

  const newRefresh = getCookieValue(refreshed, "refreshToken");
  assert.ok(newRefresh);
  assert.notEqual(newRefresh, oldRefresh);

  // Old token should be revoked in DB (rotation)
  const pool = getPool();
  const [rows] = await pool.execute(
    "SELECT revoked_at, replaced_by FROM refresh_tokens WHERE token_hash = ? LIMIT 1",
    [hashToken(oldRefresh)]
  );
  assert.equal(rows.length, 1);
  assert.ok(rows[0].revoked_at !== null);
  assert.ok(rows[0].replaced_by !== null);
});

test("POST /api/auth/refresh rejects missing refresh cookie", async () => {
  const res = await request(app).post("/api/auth/refresh").send();
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "REFRESH_TOKEN_MISSING");
});

test("POST /api/auth/refresh rejects invalid refresh token", async () => {
  const res = await request(app)
    .post("/api/auth/refresh")
    .set("Cookie", ["refreshToken=totally-invalid-token"])
    .send();
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "REFRESH_TOKEN_INVALID");
});

test("POST /api/auth/refresh rejects expired refresh token", async () => {
  const email = uniqueEmail("expired");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });
  const agent = request.agent(app);
  const login = await agent.post("/api/auth/login").send({ email, password });
  const refreshToken = getCookieValue(login, "refreshToken");
  assert.ok(refreshToken);

  const pool = getPool();
  await pool.execute(
    "UPDATE refresh_tokens SET expires_at = DATE_SUB(NOW(), INTERVAL 1 HOUR) WHERE token_hash = ?",
    [hashToken(refreshToken)]
  );

  const res = await agent.post("/api/auth/refresh").send();
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "REFRESH_TOKEN_EXPIRED");
});

test("POST /api/auth/refresh detects reuse and revokes token family", async () => {
  const email = uniqueEmail("reuse");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });
  const agent = request.agent(app);

  const login = await agent.post("/api/auth/login").send({ email, password });
  const oldRefresh = getCookieValue(login, "refreshToken");
  assert.ok(oldRefresh);

  // Legitimate rotation
  const rotated = await agent.post("/api/auth/refresh").send();
  assert.equal(rotated.status, 200);
  const newRefresh = getCookieValue(rotated, "refreshToken");
  assert.ok(newRefresh);
  assert.notEqual(newRefresh, oldRefresh);

  // Reuse old (already-rotated) token -> should detect reuse and revoke family
  const reuse = await request(app)
    .post("/api/auth/refresh")
    .set("Cookie", [`refreshToken=${oldRefresh}`])
    .send();
  assert.equal(reuse.status, 401);
  assert.equal(reuse.errorCode || reuse.body.error.code, "REFRESH_TOKEN_REUSE_DETECTED");

  // The new token should also be revoked because the whole family was revoked
  const pool = getPool();
  const [rows] = await pool.execute(
    "SELECT revoked_at FROM refresh_tokens WHERE token_hash = ? LIMIT 1",
    [hashToken(newRefresh)]
  );
  assert.equal(rows.length, 1);
  assert.ok(rows[0].revoked_at !== null);

  // And using the new token now fails
  const afterReuse = await request(app)
    .post("/api/auth/refresh")
    .set("Cookie", [`refreshToken=${newRefresh}`])
    .send();
  assert.equal(afterReuse.status, 401);
});

test("POST /api/auth/logout revokes current refresh token and clears cookie", async () => {
  const email = uniqueEmail("logout");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });
  const agent = request.agent(app);
  const login = await agent.post("/api/auth/login").send({ email, password });
  const refreshToken = getCookieValue(login, "refreshToken");

  const res = await agent.post("/api/auth/logout").send();
  assert.equal(res.status, 200);
  assert.equal(res.body.success, true);

  // Cookie should be cleared
  const cleared = getCookie(res, "refreshToken");
  assert.ok(cleared);
  assert.match(cleared, /refreshToken=;/i);

  // Token should be revoked in DB
  const pool = getPool();
  const [rows] = await pool.execute(
    "SELECT revoked_at FROM refresh_tokens WHERE token_hash = ? LIMIT 1",
    [hashToken(refreshToken)]
  );
  assert.equal(rows.length, 1);
  assert.ok(rows[0].revoked_at !== null);
});

test("POST /api/auth/logout-all revokes all active refresh tokens for user", async () => {
  const email = uniqueEmail("logoutall");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });

  // Create two sessions
  const login1 = await request(app).post("/api/auth/login").send({ email, password });
  const login2 = await request(app).post("/api/auth/login").send({ email, password });
  assert.equal(login1.status, 200);
  assert.equal(login2.status, 200);

  const token1 = getCookieValue(login1, "refreshToken");
  const token2 = getCookieValue(login2, "refreshToken");
  const accessToken = login1.body.data.accessToken;

  const res = await request(app)
    .post("/api/auth/logout-all")
    .set("Authorization", `Bearer ${accessToken}`)
    .send();
  assert.equal(res.status, 200);
  assert.equal(res.body.success, true);

  const pool = getPool();
  for (const t of [token1, token2]) {
    const [rows] = await pool.execute(
      "SELECT revoked_at FROM refresh_tokens WHERE token_hash = ? LIMIT 1",
      [hashToken(t)]
    );
    assert.equal(rows.length, 1);
    assert.ok(rows[0].revoked_at !== null, "all tokens should be revoked");
  }
});

test("POST /api/auth/logout-all requires authentication", async () => {
  const res = await request(app).post("/api/auth/logout-all").send();
  assert.equal(res.status, 401);
});

test("SQL injection attempt in login email is handled safely", async () => {
  // Register a real user
  const email = uniqueEmail("sqli");
  const password = "Password123!";
  await request(app).post("/api/auth/register").send({ email, password });

  const res = await request(app).post("/api/auth/login").send({
    email: "' OR 1=1 -- ",
    password: "anything",
  });

  // Should fail validation (invalid email format) or be treated as not found; never succeed.
  assert.notEqual(res.status, 200);
  assert.ok([400, 401].includes(res.status));
});

test("protected endpoint rejects malformed Authorization header", async () => {
  const res = await request(app)
    .get("/api/auth/me")
    .set("Authorization", "Token abc");
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "UNAUTHORIZED");
});

test("GET /api/auth/me rejects expired access token", async () => {
  const jwt = require("jsonwebtoken");
  const { env } = require("../src/config/environment");
  const email = uniqueEmail("expiredtoken");
  const password = "Password123!";
  const register = await request(app).post("/api/auth/register").send({ email, password });
  assert.equal(register.status, 201);
  const userId = register.body.data.user.id;

  const expiredToken = jwt.sign(
    { sub: String(userId), role: "user", email: email.toLowerCase() },
    env.jwt.accessSecret,
    {
      algorithm: "HS256",
      expiresIn: -10,
      issuer: env.jwt.issuer,
      audience: env.jwt.audience,
    }
  );

  const res = await request(app)
    .get("/api/auth/me")
    .set("Authorization", `Bearer ${expiredToken}`);
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, "ACCESS_TOKEN_EXPIRED");
});
