const mysql = require("mysql2/promise");
const { env } = require("./environment");

let pool;

function getDatabaseName() {
  return env.isTest ? env.db.testName : env.db.name;
}

function getPool() {
  if (!pool) {
    pool = mysql.createPool({
      host: env.db.host,
      port: env.db.port,
      user: env.db.user,
      password: env.db.password,
      database: getDatabaseName(),
      waitForConnections: true,
      connectionLimit: 10,
      queueLimit: 0,
      // Keep DATETIME handling deterministic across app/DB.
      timezone: "Z",
      dateStrings: true,
    });
  }
  return pool;
}

async function query(sql, params = []) {
  const [rows] = await getPool().execute(sql, params);
  return rows;
}

async function getConnection() {
  return getPool().getConnection();
}

async function pingDatabase() {
  const conn = await getPool().getConnection();
  try {
    await conn.ping();
  } finally {
    conn.release();
  }
}

async function closePool() {
  if (pool) {
    await pool.end();
    pool = null;
  }
}

module.exports = {
  getPool,
  getConnection,
  query,
  pingDatabase,
  closePool,
  getDatabaseName,
};
