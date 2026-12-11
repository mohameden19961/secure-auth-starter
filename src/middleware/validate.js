const { ZodError } = require("zod");

/**
 * Validate req using a Zod schema shaped as { body, query, params }.
 * Parsed/sanitized values replace the originals.
 */
function validate(schema) {
  return (req, _res, next) => {
    try {
      const parsed = schema.parse({
        body: req.body,
        query: req.query,
        params: req.params,
      });

      if (parsed.body !== undefined) req.body = parsed.body;
      if (parsed.query !== undefined) req.query = parsed.query;
      if (parsed.params !== undefined) req.params = parsed.params;

      next();
    } catch (err) {
      if (err instanceof ZodError) {
        const details = err.issues.map((issue) => ({
          path: issue.path.join("."),
          message: issue.message,
        }));
        const error = new Error("Validation failed");
        error.statusCode = 400;
        error.code = "VALIDATION_ERROR";
        error.details = details;
        return next(error);
      }
      return next(err);
    }
  };
}

module.exports = { validate };
