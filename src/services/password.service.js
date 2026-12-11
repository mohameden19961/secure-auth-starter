const argon2 = require("argon2");

/**
 * Argon2id configuration.
 * Values follow OWASP Password Storage Cheat Sheet minimum recommendations.
 * Tune for your production hardware/latency budget (target ~250-500ms per hash).
 */
const HASH_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 19456, // 19 MiB
  timeCost: 2,
  parallelism: 1,
};

const MAX_PASSWORD_LENGTH = 128; // prevent DoS via extremely large inputs
const MIN_PASSWORD_LENGTH = 8;

function assertPasswordInput(password) {
  if (typeof password !== "string") {
    const err = new Error("Password must be a string");
    err.statusCode = 400;
    err.code = "INVALID_PASSWORD_TYPE";
    throw err;
  }
  if (password.length < MIN_PASSWORD_LENGTH) {
    const err = new Error(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
    err.statusCode = 400;
    err.code = "PASSWORD_TOO_SHORT";
    throw err;
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    const err = new Error(`Password must be at most ${MAX_PASSWORD_LENGTH} characters`);
    err.statusCode = 400;
    err.code = "PASSWORD_TOO_LONG";
    throw err;
  }
}

/**
 * Hash a plaintext password using Argon2id.
 * A unique random salt is generated internally by the argon2 library and
 * embedded in the returned encoded hash string.
 */
async function hashPassword(password) {
  assertPasswordInput(password);
  return argon2.hash(password, HASH_OPTIONS);
}

/**
 * Verify a plaintext password against an encoded Argon2 hash.
 * Returns true on match, false otherwise. Never throws for a normal mismatch.
 */
async function verifyPassword(password, encodedHash) {
  if (typeof password !== "string" || typeof encodedHash !== "string") {
    return false;
  }
  if (password.length === 0 || password.length > MAX_PASSWORD_LENGTH) {
    return false;
  }
  try {
    return await argon2.verify(encodedHash, password);
  } catch {
    // Treat malformed/corrupted hashes as a non-match; do not leak details.
    return false;
  }
}

module.exports = {
  hashPassword,
  verifyPassword,
  HASH_OPTIONS,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_LENGTH,
};
