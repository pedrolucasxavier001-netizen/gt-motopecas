// Cria as tabelas (se faltarem) e garante o usuário dono a partir dos segredos.
// Idempotente: rodar de novo não duplica nem sobrescreve a senha já cadastrada.
import { ensureSchema, query, closePool } from "./db.mjs";
import { hashPassword } from "./security.mjs";

const email = String(process.env.OWNER_EMAIL || "").trim().toLowerCase();
const senha = String(process.env.OWNER_INITIAL_PASSWORD || "");

if (!email || !senha) {
  console.error("[migrate] OWNER_EMAIL / OWNER_INITIAL_PASSWORD não definidas.");
  process.exit(1);
}
if (senha.length < 10) {
  console.error("[migrate] A senha inicial precisa de pelo menos 10 caracteres.");
  process.exit(1);
}

await ensureSchema();
const rows = await query("SELECT id FROM admins WHERE email = ? LIMIT 1", [email]);
if (rows.length) {
  console.log("[migrate] Tabelas ok; dono já cadastrado, senha mantida.");
} else {
  await query("INSERT INTO admins (email, password_hash) VALUES (?, ?)", [email, hashPassword(senha)]);
  console.log("[migrate] Tabelas criadas e dono cadastrado.");
}
await closePool();
