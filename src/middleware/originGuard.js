const { env } = require("../config/environment");

/**
 * CSRF mitigation for cookie-authenticated endpoints.
 * Validates the Origin (or Referer origin) of mutating browser requests
 * against the configured allowlist. Requests without an Origin header (e.g.
 * server-to-server, curl, mobile clients) are allowed because browsers always
 * send Origin on cross-origin/credentialed requests; CSRF requires a browser.
 */
function requireTrustedOrigin(req, _res, next) {
  const safeMethods = ["GET", "HEAD", "OPTIONS"];
  if (safeMethods.includes(req.method)) {
    return next();
  }

  const origin = req.headers.origin;
  const referer = req.headers.referer;

  let requestOrigin = origin;
  if (!requestOrigin && referer) {
    try {
      requestOrigin = new URL(referer).origin;
    } catch {
      requestOrigin = undefined;
    }
  }

  // No origin header: non-browser client; allow.
  if (!requestOrigin) {
    return next();
  }

  if (env.corsOrigins.includes(requestOrigin)) {
    return next();
  }

  const err = new Error("Origin not allowed");
  err.statusCode = 403;
  err.code = "ORIGIN_NOT_ALLOWED";
  return next(err);
}

module.exports = { requireTrustedOrigin };
