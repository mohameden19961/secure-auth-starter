const { z } = require("zod");

const emailSchema = z
  .string()
  .trim()
  .min(1, "Email is required")
  .email("Email must be a valid email address")
  .max(255, "Email must be at most 255 characters")
  .transform((v) => v.toLowerCase());

const passwordSchema = z
  .string()
  .min(8, "Password must be at least 8 characters")
  .max(128, "Password must be at most 128 characters");

const registerSchema = z.object({
  body: z.object({
    email: emailSchema,
    password: passwordSchema,
  }),
  query: z.object({}).optional().default({}),
  params: z.object({}).optional().default({}),
});

const loginSchema = z.object({
  body: z.object({
    email: emailSchema,
    // Do not enforce complexity on login to avoid leaking policy; just bound length.
    password: z.string().min(1, "Password is required").max(128),
  }),
  query: z.object({}).optional().default({}),
  params: z.object({}).optional().default({}),
});

module.exports = {
  registerSchema,
  loginSchema,
};
