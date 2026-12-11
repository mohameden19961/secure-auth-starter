const crypto = require("crypto");

const isTest = process.env.NODE_ENV === "test";

function readEnv(name, fallback) {
  const value = process.env[name];
  if (value === undefined || value === "") {
    return fallback;
  }
  return value;
}

function required(name, fallbackForTest) {
  const value = readEnv(name, undefined);
  if (value !== undefined) return value;
  if (isTest && fallbackForTest !== undefined) return fallbackForTest;
  throw new Error(`Missing required environment variable: ${name}`);
}

function toInt(name, fallback) {
  const raw = readEnv(name, undefined);
  if (raw === undefined) return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`Environment variable ${name} must be a non-negative integer`);
  }
  return value;
}

function toBool(name, fallback) {
  const raw = readEnv(name, undefined);
  if (raw === undefined) return fallback;
  if (raw === "true") return true;
  if (raw === "false") return false;
  throw new Error(`Environment variable ${name} must be 'true' or 'false'`);
}

function parseOrigins(value) {
  if (!value) return [];
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

const env = {
  nodeEnv: readEnv("NODE_ENV", "development"),
  isProduction: readEnv("NODE_ENV", "development") === "production",
  isTest,
  port: toInt("PORT", 3000),

  db: {
    host: readEnv("DB_HOST", "localhost"),
    port: toInt("DB_PORT", 3306),
    user: readEnv("DB_USER", "root"),
    password: readEnv("DB_PASSWORD", ""),
    name: readEnv("DB_NAME", "secure_auth"),
    // Separate DB name for automated tests to avoid destructive operations on dev data.
    testName: readEnv("DB_NAME_TEST", "secure_auth_test"),
  },

  jwt: {
    // Test fallback is random per process; production/dev must supply a real secret.
    accessSecret: required(
      "JWT_ACCESS_SECRET",
      crypto.randomBytes(64).toString("hex")
    ),
    accessExpiresIn: readEnv("JWT_ACCESS_EXPIRES_IN", "15m"),
    issuer: readEnv("JWT_ISSUER", "secure-auth-api"),
    audience: readEnv("JWT_AUDIENCE", "secure-auth-client"),
  },

  refreshTokenExpiresDays: toInt("REFRESH_TOKEN_EXPIRES_DAYS", 7),

  corsOrigins: parseOrigins(
    readEnv("CORS_ORIGINS", readEnv("FRONTEND_URL", "http://localhost:5173"))
  ),

  cookie: {
    secure:
      readEnv("COOKIE_SECURE", undefined) !== undefined
        ? toBool("COOKIE_SECURE", false)
        : readEnv("NODE_ENV", "development") === "production",
    sameSite: readEnv("COOKIE_SAMESITE", "lax"),
  },
};

function validateEnvironment() {
  const missing = [];
  if (!isTest && !readEnv("JWT_ACCESS_SECRET")) missing.push("JWT_ACCESS_SECRET");
  if (!isTest && !readEnv("DB_NAME")) missing.push("DB_NAME");

  if (missing.length > 0) {
    throw new Error(
      `Missing required environment variables: ${missing.join(", ")}`
    );
  }

  if (env.jwt.accessSecret.length < 32) {
    throw new Error("JWT_ACCESS_SECRET must be at least 32 characters long");
  }

  if (!["lax", "strict", "none"].includes(env.cookie.sameSite)) {
    throw new Error("COOKIE_SAMESITE must be one of: lax, strict, none");
  }

  if (env.cookie.sameSite === "none" && !env.cookie.secure) {
    throw new Error("COOKIE_SAMESITE='none' requires COOKIE_SECURE=true");
  }

  if (env.refreshTokenExpiresDays < 1) {
    throw new Error("REFRESH_TOKEN_EXPIRES_DAYS must be >= 1");
  }
}

module.exports = { env, validateEnvironment };
