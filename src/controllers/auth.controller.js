const authService = require("../services/auth.service");
const { env } = require("../config/environment");
const {
  setRefreshTokenCookie,
  clearRefreshTokenCookie,
  REFRESH_COOKIE_NAME,
} = require("../utils/cookies");

function getRequestRefreshToken(req) {
  return req.cookies ? req.cookies[REFRESH_COOKIE_NAME] : undefined;
}

async function register(req, res) {
  const { email, password } = req.body;
  const user = await authService.register({ email, password });

  res.status(201).json({
    success: true,
    message: "User registered successfully",
    data: { user },
  });
}

async function login(req, res) {
  const { email, password } = req.body;
  const result = await authService.login({ email, password });

  setRefreshTokenCookie(res, result.refreshToken);

  res.status(200).json({
    success: true,
    message: "Login successful",
    data: {
      user: result.user,
      accessToken: result.accessToken,
      tokenType: "Bearer",
      expiresIn: env.jwt.accessExpiresIn,
    },
  });
}

async function refresh(req, res) {
  const refreshToken = getRequestRefreshToken(req);
  const result = await authService.refresh({ refreshToken });

  setRefreshTokenCookie(res, result.refreshToken);

  res.status(200).json({
    success: true,
    message: "Token refreshed successfully",
    data: {
      accessToken: result.accessToken,
      tokenType: "Bearer",
      expiresIn: env.jwt.accessExpiresIn,
    },
  });
}

async function logout(req, res) {
  const refreshToken = getRequestRefreshToken(req);
  await authService.logout({ refreshToken });
  clearRefreshTokenCookie(res);

  res.status(200).json({
    success: true,
    message: "Logged out successfully",
  });
}

async function logoutAll(req, res) {
  await authService.logoutAll({ userId: req.user.id });
  clearRefreshTokenCookie(res);

  res.status(200).json({
    success: true,
    message: "All sessions have been logged out",
  });
}

async function me(req, res) {
  const user = await authService.getCurrentUser({ userId: req.user.id });

  res.status(200).json({
    success: true,
    data: { user },
  });
}

module.exports = {
  register,
  login,
  refresh,
  logout,
  logoutAll,
  me,
};
