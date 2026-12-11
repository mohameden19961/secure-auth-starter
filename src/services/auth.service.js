const crypto = require("crypto");
const { getConnection, query } = require("../config/database");
const { HttpError } = require("../utils/httpError");
const { hashPassword, verifyPassword } = require("./password.service");
const {
  signAccessToken,
  generateRefreshToken,
  hashToken,
  generateFamilyId,
  getRefreshTokenExpiresAt,
} = require("./token.service");

const GENERIC_AUTH_ERROR = "Invalid email or password";

function normalizeEmail(email) {
  return String(email).trim().toLowerCase();
}

function toPublicUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    email: row.email,
    role: row.role,
    isActive: Boolean(row.is_active),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function isExpired(expiresAt) {
  // Pool is configured with timezone 'Z' and dateStrings:true, so DATETIME
  // values come back as 'YYYY-MM-DD HH:MM:SS' in UTC.
  if (expiresAt instanceof Date) {
    return expiresAt.getTime() <= Date.now();
  }
  const normalized = String(expiresAt).replace(" ", "T");
  const iso = normalized.endsWith("Z") ? normalized : `${normalized}Z`;
  return new Date(iso).getTime() <= Date.now();
}

async function register({ email, password }) {
  const normalizedEmail = normalizeEmail(email);

  const existing = await query("SELECT id FROM users WHERE email = ? LIMIT 1", [
    normalizedEmail,
  ]);
  if (existing.length > 0) {
    throw new HttpError(409, "Email is already registered", {
      code: "EMAIL_ALREADY_EXISTS",
    });
  }

  const passwordHash = await hashPassword(password);

  try {
    const result = await query(
      `INSERT INTO users (email, password_hash, role, is_active)
       VALUES (?, ?, 'user', TRUE)`,
      [normalizedEmail, passwordHash]
    );

    const rows = await query(
      `SELECT id, email, role, is_active, created_at, updated_at
       FROM users WHERE id = ? LIMIT 1`,
      [result.insertId]
    );

    return toPublicUser(rows[0]);
  } catch (err) {
    // Handle race condition on unique email constraint.
    if (err && err.code === "ER_DUP_ENTRY") {
      throw new HttpError(409, "Email is already registered", {
        code: "EMAIL_ALREADY_EXISTS",
      });
    }
    throw err;
  }
}

async function createRefreshTokenRecord(conn, { userId, familyId }) {
  const rawToken = generateRefreshToken();
  const tokenHash = hashToken(rawToken);
  const expiresAt = getRefreshTokenExpiresAt();

  const [result] = await conn.execute(
    `INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
     VALUES (?, ?, ?, ?)`,
    [userId, tokenHash, familyId, expiresAt]
  );

  return { rawToken, tokenId: result.insertId, expiresAt };
}

async function login({ email, password }) {
  const normalizedEmail = normalizeEmail(email);

  const rows = await query(
    `SELECT id, email, password_hash, role, is_active, created_at, updated_at
     FROM users WHERE email = ? LIMIT 1`,
    [normalizedEmail]
  );

  const user = rows[0];

  // Always run password verification path shape? We avoid user-enumeration by
  // returning the same error. (Timing differences remain possible at network/DB
  // layers; Argon2 verify dominates when user exists.)
  if (!user) {
    throw new HttpError(401, GENERIC_AUTH_ERROR, { code: "INVALID_CREDENTIALS" });
  }

  const valid = await verifyPassword(password, user.password_hash);
  if (!valid) {
    throw new HttpError(401, GENERIC_AUTH_ERROR, { code: "INVALID_CREDENTIALS" });
  }

  if (!user.is_active) {
    throw new HttpError(403, "Account is disabled", { code: "ACCOUNT_DISABLED" });
  }

  const familyId = generateFamilyId();
  const conn = await getConnection();
  try {
    await conn.beginTransaction();
    const { rawToken, expiresAt } = await createRefreshTokenRecord(conn, {
      userId: user.id,
      familyId,
    });
    await conn.commit();

    const accessToken = signAccessToken(user);
    return {
      user: toPublicUser(user),
      accessToken,
      refreshToken: rawToken,
      refreshTokenExpiresAt: expiresAt,
    };
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

/**
 * Rotate a refresh token.
 * - Validates presented token exists, not expired, not revoked.
 * - Detects reuse of an already-rotated/revoked token and revokes the family.
 * - Uses SELECT ... FOR UPDATE to prevent concurrent double-rotation.
 */
async function refresh({ refreshToken }) {
  if (!refreshToken || typeof refreshToken !== "string") {
    throw new HttpError(401, "Refresh token is required", {
      code: "REFRESH_TOKEN_MISSING",
    });
  }

  const tokenHash = hashToken(refreshToken);
  const conn = await getConnection();

  try {
    await conn.beginTransaction();

    const [rows] = await conn.execute(
      `SELECT rt.id, rt.user_id, rt.token_hash, rt.family_id, rt.expires_at,
              rt.revoked_at, rt.replaced_by,
              u.email, u.role, u.is_active
       FROM refresh_tokens rt
       INNER JOIN users u ON u.id = rt.user_id
       WHERE rt.token_hash = ?
       LIMIT 1
       FOR UPDATE`,
      [tokenHash]
    );

    const record = rows[0];

    if (!record) {
      await conn.rollback();
      throw new HttpError(401, "Invalid refresh token", {
        code: "REFRESH_TOKEN_INVALID",
      });
    }

    // Reuse detection: token was already rotated/revoked -> revoke the whole family.
    if (record.revoked_at || record.replaced_by) {
      await conn.execute(
        `UPDATE refresh_tokens
         SET revoked_at = NOW()
         WHERE family_id = ? AND revoked_at IS NULL`,
        [record.family_id]
      );
      await conn.commit();
      throw new HttpError(401, "Refresh token reuse detected", {
        code: "REFRESH_TOKEN_REUSE_DETECTED",
      });
    }

    if (isExpired(record.expires_at)) {
      await conn.execute(
        `UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = ? AND revoked_at IS NULL`,
        [record.id]
      );
      await conn.commit();
      throw new HttpError(401, "Refresh token has expired", {
        code: "REFRESH_TOKEN_EXPIRED",
      });
    }

    if (!record.is_active) {
      await conn.execute(
        `UPDATE refresh_tokens
         SET revoked_at = NOW()
         WHERE user_id = ? AND revoked_at IS NULL`,
        [record.user_id]
      );
      await conn.commit();
      throw new HttpError(403, "Account is disabled", {
        code: "ACCOUNT_DISABLED",
      });
    }

    // Rotate: create replacement, then revoke old token pointing to it.
    const { rawToken: newRawToken, tokenId: newTokenId, expiresAt } =
      await createRefreshTokenRecord(conn, {
        userId: record.user_id,
        familyId: record.family_id,
      });

    await conn.execute(
      `UPDATE refresh_tokens
       SET revoked_at = NOW(), replaced_by = ?
       WHERE id = ? AND revoked_at IS NULL`,
      [newTokenId, record.id]
    );

    await conn.commit();

    const accessToken = signAccessToken({
      id: record.user_id,
      email: record.email,
      role: record.role,
    });

    return {
      accessToken,
      refreshToken: newRawToken,
      refreshTokenExpiresAt: expiresAt,
      user: {
        id: record.user_id,
        email: record.email,
        role: record.role,
        isActive: Boolean(record.is_active),
      },
    };
  } catch (err) {
    // If we already committed/rolled back in handled branches, this is harmless.
    try {
      await conn.rollback();
    } catch {
      // ignore rollback errors (transaction may already be finished)
    }
    throw err;
  } finally {
    conn.release();
  }
}

async function logout({ refreshToken }) {
  if (!refreshToken || typeof refreshToken !== "string") {
    // Idempotent logout: nothing to revoke.
    return { revoked: false };
  }

  const tokenHash = hashToken(refreshToken);
  const result = await query(
    `UPDATE refresh_tokens
     SET revoked_at = NOW()
     WHERE token_hash = ? AND revoked_at IS NULL`,
    [tokenHash]
  );

  return { revoked: result.affectedRows > 0 };
}

async function logoutAll({ userId }) {
  const result = await query(
    `UPDATE refresh_tokens
     SET revoked_at = NOW()
     WHERE user_id = ? AND revoked_at IS NULL`,
    [userId]
  );
  return { revokedCount: result.affectedRows || 0 };
}

async function getCurrentUser({ userId }) {
  const rows = await query(
    `SELECT id, email, role, is_active, created_at, updated_at
     FROM users WHERE id = ? LIMIT 1`,
    [userId]
  );

  const user = rows[0];
  if (!user) {
    throw new HttpError(404, "User not found", { code: "USER_NOT_FOUND" });
  }
  if (!user.is_active) {
    throw new HttpError(403, "Account is disabled", { code: "ACCOUNT_DISABLED" });
  }

  return toPublicUser(user);
}

module.exports = {
  register,
  login,
  refresh,
  logout,
  logoutAll,
  getCurrentUser,
  normalizeEmail,
};
