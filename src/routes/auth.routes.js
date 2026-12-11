const express = require("express");
const rateLimit = require("express-rate-limit");
const { asyncHandler } = require("../utils/asyncHandler");
const { validate } = require("../middleware/validate");
const { authenticate } = require("../middleware/authenticate");
const { requireTrustedOrigin } = require("../middleware/originGuard");
const { registerSchema, loginSchema } = require("../validators/auth.validator");
const authController = require("../controllers/auth.controller");

const router = express.Router();

// Skip rate limiting in tests to keep the suite deterministic.
const isTest = process.env.NODE_ENV === "test";

function makeLimiter({ windowMs, max, message }) {
  return rateLimit({
    windowMs,
    max,
    standardHeaders: true,
    legacyHeaders: false,
    skip: () => isTest,
    message: {
      success: false,
      error: {
        code: "RATE_LIMIT_EXCEEDED",
        message,
      },
    },
  });
}

const registerLimiter = makeLimiter({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 10,
  message: "Too many registration attempts. Please try again later.",
});

const loginLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10,
  message: "Too many login attempts. Please try again later.",
});

const refreshLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 20,
  message: "Too many refresh attempts. Please try again later.",
});

// Origin validation mitigates CSRF for cookie-based refresh/logout flows.
router.use(requireTrustedOrigin);

router.post(
  "/register",
  registerLimiter,
  validate(registerSchema),
  asyncHandler(authController.register)
);

router.post(
  "/login",
  loginLimiter,
  validate(loginSchema),
  asyncHandler(authController.login)
);

router.post("/refresh", refreshLimiter, asyncHandler(authController.refresh));
router.post("/logout", asyncHandler(authController.logout));

router.post("/logout-all", authenticate, asyncHandler(authController.logoutAll));
router.get("/me", authenticate, asyncHandler(authController.me));

module.exports = router;
