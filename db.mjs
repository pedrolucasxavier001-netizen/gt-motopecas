// Acesso ao banco gerenciado (MySQL). Todas as consultas usam parâmetros (?),
// nunca interpolação de texto do usuário na SQL.
import mysql from "mysql2/promise";

let pool = null;

export function getPool() {
  if (pool) return pool;
  const url = process.env.DATABASE_URL;
  if (!url) throw new Error("DATABASE_URL não definida");
  pool = mysql.createPool({
    uri: url,
    connectionLimit: 5,
    maxIdle: 2, // menor que connectionLimit: fecha conexões ociosas antes do timeout do banco
    idleTimeout: 240000,
    enableKeepAlive: false,
  });
  return pool;
}

export async function query(sql, params = []) {
  const [rows] = await getPool().execute(sql, params);
  return rows;
}

export async function closePool() {
  if (pool) { await pool.end(); pool = null; }
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS admins (
    id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(254) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS products (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    code VARCHAR(30) NOT NULL,
    name VARCHAR(160) NOT NULL,
    category VARCHAR(80) NOT NULL,
    price_cents INT NULL,
    promo_cents INT NULL,
    stock INT NULL,
    description VARCHAR(500) NOT NULL DEFAULT '',
    photo TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_products_code (code)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS sessions (
    token_hash CHAR(64) PRIMARY KEY,
    admin_id INT NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_sessions_admin (admin_id),
    INDEX idx_sessions_exp (expires_at)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS password_resets (
    token_hash CHAR(64) PRIMARY KEY,
    admin_id INT NOT NULL,
    expires_at DATETIME NOT NULL,
    used_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_resets_admin (admin_id)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    admin_id INT NULL,
    event VARCHAR(60) NOT NULL,
    ip VARCHAR(64) NULL,
    detail VARCHAR(500) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_audit_created (created_at),
    INDEX idx_audit_event (event)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
];

export async function ensureSchema() {
  for (const sql of SCHEMA) await query(sql);
}

export async function logAudit(adminId, event, ip, detail) {
  try {
    await query(
      "INSERT INTO audit_logs (admin_id, event, ip, detail) VALUES (?, ?, ?, ?)",
      [adminId ?? null, String(event).slice(0, 60), String(ip || "").slice(0, 64), detail ? String(detail).slice(0, 500) : null],
    );
  } catch (e) {
    console.error("[audit] falha ao registrar:", e.code || e.message);
  }
}
