const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { env } = require("../config/environment");

const ACCESS_TOKEN_ALGORITHM = "HS256";

/**
 * Sign a short-lived access token (JWT).
 * Only minimal claims are included; never put sensitive data in the token.
 */
function signAccessToken(user) {
  const payload = {
    sub: String(user.id),
    role: user.role,
    email: user.email,
  };

  return jwt.sign(payload, env.jwt.accessSecret, {
    algorithm: ACCESS_TOKEN_ALGORITHM,
    expiresIn: env.jwt.accessExpiresIn,
    issuer: env.jwt.issuer,
    audience: env.jwt.audience,
  });
}

/**
 * Verify and decode an access token.
 * Throws on invalid/expired/tampered tokens.
 */
function verifyAccessToken(token) {
  return jwt.verify(token, env.jwt.accessSecret, {
    algorithms: [ACCESS_TOKEN_ALGORITHM],
    issuer: env.jwt.issuer,
    audience: env.jwt.audience,
  });
}

/**
 * Generate a cryptographically random opaque refresh token.
 * The raw value is sent to the client (HTTP-only cookie); only its hash is stored.
 */
function generateRefreshToken() {
  return crypto.randomBytes(48).toString("base64url");
}

/**
 * Hash a refresh token for storage/lookup. SHA-256 is deterministic so we can
 * look up the presented token, and one-way so the DB never holds the raw value.
 */
function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function generateFamilyId() {
  return crypto.randomUUID();
}

function getRefreshTokenExpiresAt() {
  const expires = new Date();
  expires.setDate(expires.getDate() + env.refreshTokenExpiresDays);
  return expires;
}

module.exports = {
  signAccessToken,
  verifyAccessToken,
  generateRefreshToken,
  hashToken,
  generateFamilyId,
  getRefreshTokenExpiresAt,
};
