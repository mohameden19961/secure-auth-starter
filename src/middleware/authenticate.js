const { verifyAccessToken } = require("../services/token.service");

function unauthorized(message = "Authentication required") {
  const err = new Error(message);
  err.statusCode = 401;
  err.code = "UNAUTHORIZED";
  return err;
}

/**
 * Requires a valid Bearer access token.
 * Attaches { id, role, email } to req.user.
 */
function authenticate(req, _res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || typeof authHeader !== "string") {
    return next(unauthorized("Missing Authorization header"));
  }

  const [scheme, token] = authHeader.split(" ");
  if (scheme !== "Bearer" || !token) {
    return next(unauthorized("Authorization header must use Bearer scheme"));
  }

  try {
    const payload = verifyAccessToken(token);
    req.user = {
      id: Number(payload.sub),
      role: payload.role,
      email: payload.email,
    };
    return next();
  } catch (err) {
    if (err && err.name === "TokenExpiredError") {
      const error = unauthorized("Access token has expired");
      error.code = "ACCESS_TOKEN_EXPIRED";
      return next(error);
    }
    const error = unauthorized("Invalid access token");
    error.code = "ACCESS_TOKEN_INVALID";
    return next(error);
  }
}

/**
 * Role-based authorization guard. Must be used after authenticate().
 */
function requireRole(...allowedRoles) {
  return (req, _res, next) => {
    if (!req.user) {
      return next(unauthorized());
    }
    if (!allowedRoles.includes(req.user.role)) {
      const err = new Error("You do not have permission to perform this action");
      err.statusCode = 403;
      err.code = "FORBIDDEN";
      return next(err);
    }
    return next();
  };
}

module.exports = { authenticate, requireRole };
