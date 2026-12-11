const { env } = require("../config/environment");

/**
 * Centralized error handler. Ensures consistent JSON error responses and avoids
 * leaking internal details or secrets.
 */
function errorHandler(err, _req, res, _next) {
  let statusCode = err.statusCode || err.status || 500;
  let code = err.code || "INTERNAL_SERVER_ERROR";
  let message = err.message || "Internal server error";
  let details = err.details;

  // Malformed JSON body from express.json()
  if (err.type === "entity.parse.failed") {
    statusCode = 400;
    code = "INVALID_JSON";
    message = "Invalid JSON request body";
    details = undefined;
  }

  // MySQL duplicate key
  if (err.code === "ER_DUP_ENTRY") {
    statusCode = 409;
    code = "DUPLICATE_RESOURCE";
    message = "Resource already exists";
  }

  // JWT library errors (fallback if they bubble up)
  if (err.name === "JsonWebTokenError") {
    statusCode = 401;
    code = "ACCESS_TOKEN_INVALID";
    message = "Invalid access token";
  }
  if (err.name === "TokenExpiredError") {
    statusCode = 401;
    code = "ACCESS_TOKEN_EXPIRED";
    message = "Access token has expired";
  }

  if (statusCode >= 500) {
    // Log server-side errors without exposing sensitive request data.
    console.error("[error]", {
      message: err.message,
      code: err.code,
      stack: env.isProduction ? undefined : err.stack,
    });
    message = "Internal server error";
    details = undefined;
    code = "INTERNAL_SERVER_ERROR";
  }

  const payload = {
    success: false,
    error: {
      code,
      message,
    },
  };

  if (details && statusCode < 500) {
    payload.error.details = details;
  }

  res.status(statusCode).json(payload);
}

module.exports = { errorHandler };
