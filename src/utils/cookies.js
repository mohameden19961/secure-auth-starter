const { env } = require("../config/environment");

const REFRESH_COOKIE_NAME = "refreshToken";

function getRefreshCookieOptions() {
  const maxAgeMs = env.refreshTokenExpiresDays * 24 * 60 * 60 * 1000;
  return {
    httpOnly: true,
    secure: env.cookie.secure,
    sameSite: env.cookie.sameSite,
    path: "/api/auth",
    maxAge: maxAgeMs,
  };
}

function setRefreshTokenCookie(res, token) {
  res.cookie(REFRESH_COOKIE_NAME, token, getRefreshCookieOptions());
}

function clearRefreshTokenCookie(res) {
  const options = getRefreshCookieOptions();
  // clearCookie must match the original cookie attributes.
  res.clearCookie(REFRESH_COOKIE_NAME, {
    httpOnly: options.httpOnly,
    secure: options.secure,
    sameSite: options.sameSite,
    path: options.path,
  });
}

module.exports = {
  REFRESH_COOKIE_NAME,
  setRefreshTokenCookie,
  clearRefreshTokenCookie,
};
