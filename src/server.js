require("dotenv").config();

const { app } = require("./app");
const { env, validateEnvironment } = require("./config/environment");
const { pingDatabase, closePool } = require("./config/database");

let server;

async function start() {
  validateEnvironment();
  await pingDatabase();
  console.log(`Database connected (${env.isTest ? env.db.testName : env.db.name}).`);

  server = app.listen(env.port, () => {
    console.log(`Secure Auth API listening on port ${env.port} (${env.nodeEnv})`);
  });
}

async function shutdown(signal) {
  console.log(`Received ${signal}. Shutting down gracefully...`);
  try {
    if (server) {
      await new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    }
    await closePool();
    process.exit(0);
  } catch (err) {
    console.error("Error during shutdown:", err.message);
    process.exit(1);
  }
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

start().catch((err) => {
  console.error("Failed to start server:", err.message);
  process.exit(1);
});
