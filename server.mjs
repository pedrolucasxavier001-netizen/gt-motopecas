// GT Moto Peças — servidor da loja e do Painel ADM.
// - Catálogo público somente leitura (GET /api/products)
// - Escrita somente com sessão do dono + token CSRF
// - Senha com hash scrypt, sessão opaca no banco, cookie HttpOnly/Secure/SameSite=None
// - Validação completa no servidor, rate limiting, logs de auditoria, headers de segurança
import http from "node:http";
import fs from "node:fs/promises";
import fsSync from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { query, ensureSchema, logAudit } from "./db.mjs";
import {
  hashPassword, verifyPassword, verifyDummy, newToken, tokenHash,
  SESSION_COOKIE, CSRF_COOKIE, SESSION_TTL_MS, RateLimiter,
  parseCookies, cookieHeader, clearCookieHeader, csrfMatches, publicOrigin, clientIp, originOk,
} from "./security.mjs";
import { sendResetEmail } from "./mail.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SERVER_DIR = path.dirname(fileURLToPath(import.meta.url));
// No pacote para download, a vitrine fica na pasta "site/" ao lado de "painel-adm/";
// no projeto/hospedagem, fica em "public/". Aceita os dois layouts.
const PUBLIC_DIR = [path.join(SERVER_DIR, "public"), path.join(SERVER_DIR, "site"), path.join(ROOT, "public"), path.join(ROOT, "site")]
  .find(d => { try { return fsSync.statSync(d).isDirectory(); } catch { return false; } }) || path.join(ROOT, "public");
const PORT = Number(process.env.PORT || 3000);
const HOST = "0.0.0.0";
const MAX_BODY = 3 * 1024 * 1024; // 3 MB (foto embutida reduzida + JSON)
const RESET_TTL_MS = 30 * 60 * 1000; // link de redefinição expira em 30 minutos

const CATEGORIAS = [
  "Motor", "Peças para motor", "Freios", "Suspensão", "Transmissão", "Elétrica",
  "Escapamento", "Pneus e rodas", "Carenagem e plásticos", "Acessórios", "Outros",
];

const loginLimiter = new RateLimiter(10, 15 * 60 * 1000); // 10 tentativas / 15 min por IP+e-mail
const resetLimiter = new RateLimiter(5, 60 * 60 * 1000); // 5 pedidos / hora
const apiLimiter = new RateLimiter(600, 60 * 1000); // teto geral por IP

const MIME = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8",
  ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
  ".svg": "image/svg+xml", ".ico": "image/x-icon", ".webp": "image/webp",
  ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8",
};

// ---------- Cabeçalhos de segurança ----------
// Obs.: sem X-Frame-Options DENY/SAMEORIGIN e sem frame-ancestors restrito,
// porque o Preview do Manus é um iframe externo. O CSP abaixo bloqueia scripts
// não autorizados (anti-XSS) e mantém o site embutível só onde a plataforma permite.
function securityHeaders(res) {
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(self), microphone=(), geolocation=()");
  res.setHeader("Content-Security-Policy", [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: https:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors https://manus.im https://*.manus.im https://*.manus.computer",
  ].join("; "));
}

// ---------- Helpers HTTP ----------
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", chunk => {
      size += chunk.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error("corpo muito grande"), { status: 413 })); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}")); }
      catch { reject(Object.assign(new Error("JSON inválido"), { status: 400 })); }
    });
    req.on("error", reject);
  });
}

// ---------- Validação no servidor ----------
const cleanText = (v, max) => String(v ?? "").replace(/[<>"'&]/g, "").trim().slice(0, max);

function parsePriceToCents(v) {
  if (v === null || v === undefined || String(v).trim() === "") return null;
  if (typeof v === "number") {
    if (!Number.isFinite(v) || v < 0 || v > 9999999) throw new Error("preço inválido");
    return Math.round(v * 100);
  }
  let t = String(v).replace(/[^\d.,]/g, "");
  if (t.includes(",")) t = t.replace(/\./g, "").replace(",", ".");
  else if (!/\.\d{1,2}$/.test(t)) t = t.replace(/\./g, "");
  if (!t) return null;
  const n = Number(t);
  if (!Number.isFinite(n) || n < 0 || n > 9999999) throw new Error("preço inválido");
  return Math.round(n * 100);
}

function centsToPriceString(cents) {
  if (cents === null || cents === undefined) return "";
  return (cents / 100).toLocaleString("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function validatePhoto(v) {
  const f = String(v ?? "").trim();
  if (!f) return "";
  if (/^https:\/\/[^\s"'<>]+$/i.test(f) && f.length <= 2000) return f;
  if (/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(f)) {
    if (f.length <= 2_800_000) return f; // ~2 MB binários
    throw new Error("foto embutida muito grande (máx. ~2 MB)");
  }
  throw new Error("foto inválida: use link https ou imagem JPG/PNG/WEBP");
}

function validateProduct(body, existingCode = null) {
  const name = cleanText(body.name ?? body.nome, 160);
  const category = cleanText(body.category ?? body.categoria, 80);
  const code = cleanText(body.code ?? body.codigo ?? body.id, 30);
  const description = cleanText(body.description ?? body.descricao ?? body.desc, 500);
  if (!name) throw new Error("nome é obrigatório");
  if (!category) throw new Error("categoria é obrigatória");
  if (!CATEGORIAS.includes(category)) throw new Error("categoria inválida");
  if (!code) throw new Error("código é obrigatório");
  const priceCents = parsePriceToCents(body.price ?? body.preco);
  const promoCents = parsePriceToCents(body.promoPrice ?? body.precoPromocional ?? body.promo);
  if (promoCents !== null && priceCents !== null && promoCents >= priceCents) {
    throw new Error("preço promocional precisa ser menor que o preço normal");
  }
  let stock = null;
  const stockRaw = body.stock ?? body.estoque;
  if (stockRaw !== "" && stockRaw !== null && stockRaw !== undefined) {
    // Só dígitos são aceitos: "-5" ou "abc" são recusados (não viram estoque positivo).
    let n;
    if (typeof stockRaw === "number") n = stockRaw;
    else if (typeof stockRaw === "string" && /^\d+$/.test(stockRaw.trim())) n = Number(stockRaw.trim());
    else throw new Error("estoque inválido: use apenas números inteiros");
    if (!Number.isInteger(n) || n < 0 || n > 999999) throw new Error("estoque inválido");
    stock = n;
  }
  const photo = validatePhoto(body.photo ?? body.foto);
  return { name, category, code, description, priceCents, promoCents, stock, photo };
}

function productToArray(p) {
  return [
    p.name, p.category, centsToPriceString(p.price_cents), p.photo || "",
    p.code, p.description || "",
    p.stock === null || p.stock === undefined ? "" : String(p.stock),
    centsToPriceString(p.promo_cents),
  ];
}

// ---------- Sessão ----------
async function getAdminFromSession(req) {
  const cookies = parseCookies(req);
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const rows = await query(
    `SELECT a.id, a.email FROM sessions s JOIN admins a ON a.id = s.admin_id
     WHERE s.token_hash = ? AND s.expires_at > NOW() LIMIT 1`,
    [tokenHash(token)],
  );
  return rows[0] || null;
}

// Detalhe de auditoria sem e-mail em claro: guarda só um resumo curto (hash) do endereço.
const auditEmailTag = email => "email:" + tokenHash(String(email || "")).slice(0, 12);

function requireOrigin(req, res) {
  if (!originOk(req)) {
    sendJson(res, 403, { error: "Origem não permitida." });
    return false;
  }
  return true;
}

function requireCsrf(req, res) {
  if (!requireOrigin(req, res)) return false;
  const cookies = parseCookies(req);
  if (!csrfMatches(cookies[CSRF_COOKIE], req.headers["x-csrf-token"])) {
    sendJson(res, 403, { error: "Token de segurança inválido. Recarregue a página e tente de novo." });
    return false;
  }
  return true;
}

async function requireAdmin(req, res) {
  const admin = await getAdminFromSession(req);
  if (!admin) {
    sendJson(res, 401, { error: "Faça login no Painel ADM." });
    return null;
  }
  if (!requireCsrf(req, res)) return null;
  return admin;
}

function setSessionCookies(res, token) {
  const csrf = newToken();
  res.setHeader("Set-Cookie", [
    cookieHeader(SESSION_COOKIE, token, { maxAge: SESSION_TTL_MS / 1000, httpOnly: true }),
    cookieHeader(CSRF_COOKIE, csrf, { maxAge: SESSION_TTL_MS / 1000, httpOnly: false }),
  ]);
  return csrf;
}

// ---------- Rotas de API ----------
async function handleApi(req, res, pathname) {
  const ip = clientIp(req);

  if (pathname === "/api/health" && req.method === "GET") {
    return sendJson(res, 200, { ok: true });
  }

  if (!apiLimiter.take(ip)) {
    return sendJson(res, 429, { error: "Muitas requisições. Aguarde um minuto." });
  }

  // Catálogo público (somente leitura)
  if (pathname === "/api/products" && req.method === "GET") {
    const rows = await query(
      "SELECT code, name, category, price_cents, promo_cents, stock, description, photo FROM products ORDER BY category, code, name",
    );
    return sendJson(res, 200, { products: rows.map(productToArray) });
  }

  // Estado da sessão
  if (pathname === "/api/auth/me" && req.method === "GET") {
    const admin = await getAdminFromSession(req);
    if (!admin) return sendJson(res, 200, { authenticated: false });
    const cookies = parseCookies(req);
    return sendJson(res, 200, { authenticated: true, email: admin.email, csrf: cookies[CSRF_COOKIE] || null });
  }

  // Login do dono
  if (pathname === "/api/auth/login" && req.method === "POST") {
    if (!requireOrigin(req, res)) return;
    const body = await readJsonBody(req);
    const email = String(body.email || "").trim().toLowerCase().slice(0, 254);
    const password = String(body.password || "").slice(0, 200);
    if (!email || !password) return sendJson(res, 400, { error: "Informe e-mail e senha." });
    if (!loginLimiter.take(`${ip}:${email}`)) {
      await logAudit(null, "login_rate_limited", ip, auditEmailTag(email));
      return sendJson(res, 429, { error: "Muitas tentativas de login. Aguarde alguns minutos." });
    }
    const rows = await query("SELECT id, email, password_hash FROM admins WHERE email = ? LIMIT 1", [email]);
    const admin = rows[0];
    const ok = admin ? verifyPassword(password, admin.password_hash) : verifyDummy(password);
    if (!ok) {
      await logAudit(admin?.id ?? null, "login_failed", ip, auditEmailTag(email));
      return sendJson(res, 401, { error: "E-mail ou senha incorretos." });
    }
    await query("DELETE FROM sessions WHERE expires_at <= NOW()");
    const token = newToken();
    await query(
      "INSERT INTO sessions (token_hash, admin_id, expires_at) VALUES (?, ?, ?)",
      [tokenHash(token), admin.id, new Date(Date.now() + SESSION_TTL_MS)],
    );
    const csrf = setSessionCookies(res, token);
    await logAudit(admin.id, "login_success", ip, auditEmailTag(admin.email));
    return sendJson(res, 200, { ok: true, email: admin.email, csrf });
  }

  // Logout
  if (pathname === "/api/auth/logout" && req.method === "POST") {
    if (!requireOrigin(req, res)) return;
    const cookies = parseCookies(req);
    const token = cookies[SESSION_COOKIE];
    if (token && !csrfMatches(cookies[CSRF_COOKIE], req.headers["x-csrf-token"])) {
      return sendJson(res, 403, { error: "Token de segurança inválido. Recarregue a página e tente de novo." });
    }
    if (token) await query("DELETE FROM sessions WHERE token_hash = ?", [tokenHash(token)]);
    res.setHeader("Set-Cookie", [clearCookieHeader(SESSION_COOKIE), clearCookieHeader(CSRF_COOKIE)]);
    return sendJson(res, 200, { ok: true });
  }

  // Trocar a própria senha (logado)
  if (pathname === "/api/auth/change-password" && req.method === "POST") {
    const admin = await requireAdmin(req, res);
    if (!admin) return;
    const body = await readJsonBody(req);
    const current = String(body.currentPassword || "");
    const next = String(body.newPassword || "");
    if (next.length < 10) return sendJson(res, 400, { error: "A nova senha precisa de pelo menos 10 caracteres." });
    const rows = await query("SELECT password_hash FROM admins WHERE id = ? LIMIT 1", [admin.id]);
    if (!rows[0] || !verifyPassword(current, rows[0].password_hash)) {
      await logAudit(admin.id, "password_change_failed", ip, auditEmailTag(admin.email));
      return sendJson(res, 401, { error: "Senha atual incorreta." });
    }
    await query("UPDATE admins SET password_hash = ? WHERE id = ?", [hashPassword(next), admin.id]);
    await query("DELETE FROM sessions WHERE admin_id = ? AND token_hash <> ?", [admin.id, tokenHash(parseCookies(req)[SESSION_COOKIE] || "")]);
    await logAudit(admin.id, "password_changed", ip, auditEmailTag(admin.email));
    return sendJson(res, 200, { ok: true });
  }

  // Pedir link de redefinição (resposta sempre genérica, sem revelar se o e-mail existe)
  if (pathname === "/api/auth/request-reset" && req.method === "POST") {
    if (!requireOrigin(req, res)) return;
    const body = await readJsonBody(req);
    const email = String(body.email || "").trim().toLowerCase().slice(0, 254);
    if (!email) return sendJson(res, 400, { error: "Informe o e-mail." });
    if (!resetLimiter.take(`${ip}:${email}`)) {
      return sendJson(res, 429, { error: "Muitos pedidos. Aguarde uma hora." });
    }
    const rows = await query("SELECT id FROM admins WHERE email = ? LIMIT 1", [email]);
    if (rows[0]) {
      await query("DELETE FROM password_resets WHERE admin_id = ? AND used_at IS NULL", [rows[0].id]);
      const token = newToken();
      await query(
        "INSERT INTO password_resets (token_hash, admin_id, expires_at) VALUES (?, ?, ?)",
        [tokenHash(token), rows[0].id, new Date(Date.now() + RESET_TTL_MS)],
      );
      const origin = publicOrigin(req);
      if (!origin) {
        // Host inválido/não confiável: não monta link (anti Host-header poisoning).
        await logAudit(rows[0].id, "password_reset_bad_origin", ip, "");
      } else {
        const resetUrl = `${origin}/index.html#reset=${token}`;
        const sent = await sendResetEmail(email, resetUrl);
        await logAudit(rows[0].id, "password_reset_requested", ip, sent ? "e-mail enviado" : "link gerado, e-mail não configurado");
      }
    } else {
      await logAudit(null, "password_reset_requested_unknown", ip, auditEmailTag(email));
    }
    return sendJson(res, 200, { ok: true, message: "Se o e-mail estiver cadastrado, o link de redefinição foi enviado. Ele expira em 30 minutos." });
  }

  // Redefinir a senha com o link (token de uso único, expira em 30 min)
  if (pathname === "/api/auth/reset-password" && req.method === "POST") {
    if (!requireOrigin(req, res)) return;
    const body = await readJsonBody(req);
    const token = String(body.token || "");
    const next = String(body.newPassword || "");
    if (!token) return sendJson(res, 400, { error: "Link inválido." });
    if (next.length < 10) return sendJson(res, 400, { error: "A nova senha precisa de pelo menos 10 caracteres." });
    const rows = await query(
      "SELECT admin_id FROM password_resets WHERE token_hash = ? AND used_at IS NULL AND expires_at > NOW() LIMIT 1",
      [tokenHash(token)],
    );
    if (!rows[0]) {
      await logAudit(null, "password_reset_invalid_token", ip, "");
      return sendJson(res, 400, { error: "Este link expirou ou já foi usado. Peça um novo link." });
    }
    const adminId = rows[0].admin_id;
    await query("UPDATE admins SET password_hash = ? WHERE id = ?", [hashPassword(next), adminId]);
    await query("UPDATE password_resets SET used_at = NOW() WHERE token_hash = ?", [tokenHash(token)]);
    await query("DELETE FROM sessions WHERE admin_id = ?", [adminId]);
    await logAudit(adminId, "password_reset_done", ip, "");
    return sendJson(res, 200, { ok: true });
  }

  // Criar produto (somente dono logado)
  if (pathname === "/api/products" && req.method === "POST") {
    const admin = await requireAdmin(req, res);
    if (!admin) return;
    const body = await readJsonBody(req);
    let p;
    try { p = validateProduct(body); }
    catch (e) { return sendJson(res, 400, { error: e.message }); }
    const dup = await query("SELECT id FROM products WHERE code = ? LIMIT 1", [p.code]);
    if (dup.length) return sendJson(res, 409, { error: `Já existe uma peça com o código ${p.code}.` });
    await query(
      "INSERT INTO products (code, name, category, price_cents, promo_cents, stock, description, photo) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      [p.code, p.name, p.category, p.priceCents, p.promoCents, p.stock, p.description, p.photo || null],
    );
    await logAudit(admin.id, "product_created", ip, p.code);
    return sendJson(res, 201, { ok: true });
  }

  // Atualizar produto (inclusive só a promoção)
  const productMatch = pathname.match(/^\/api\/products\/([^/]+)$/);
  if (productMatch && (req.method === "PUT" || req.method === "PATCH")) {
    const admin = await requireAdmin(req, res);
    if (!admin) return;
    const code = decodeURIComponent(productMatch[1]);
    const body = await readJsonBody(req);
    const rows = await query("SELECT * FROM products WHERE code = ? LIMIT 1", [code]);
    if (!rows[0]) return sendJson(res, 404, { error: "Peça não encontrada." });
    const current = rows[0];

    if (req.method === "PATCH" && body.onlyPromo === true) {
      const promoCents = parsePriceToCents(body.promoPrice ?? body.precoPromocional ?? body.promo);
      if (promoCents !== null && current.price_cents !== null && promoCents >= current.price_cents) {
        return sendJson(res, 400, { error: "O promocional precisa ser menor que o preço normal." });
      }
      await query("UPDATE products SET promo_cents = ? WHERE code = ?", [promoCents, code]);
      await logAudit(admin.id, "product_promo_updated", ip, code);
      return sendJson(res, 200, { ok: true });
    }

    let p;
    try { p = validateProduct(body, code); }
    catch (e) { return sendJson(res, 400, { error: e.message }); }
    if (p.code !== code) {
      const dup = await query("SELECT id FROM products WHERE code = ? LIMIT 1", [p.code]);
      if (dup.length) return sendJson(res, 409, { error: `Já existe uma peça com o código ${p.code}.` });
    }
    await query(
      "UPDATE products SET code = ?, name = ?, category = ?, price_cents = ?, promo_cents = ?, stock = ?, description = ?, photo = ? WHERE code = ?",
      [p.code, p.name, p.category, p.priceCents, p.promoCents, p.stock, p.description, p.photo || null, code],
    );
    await logAudit(admin.id, "product_updated", ip, p.code);
    return sendJson(res, 200, { ok: true });
  }

  // Excluir produto
  if (productMatch && req.method === "DELETE") {
    const admin = await requireAdmin(req, res);
    if (!admin) return;
    const code = decodeURIComponent(productMatch[1]);
    await query("DELETE FROM products WHERE code = ?", [code]);
    await logAudit(admin.id, "product_deleted", ip, code);
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: "Rota não encontrada." });
}

// ---------- Arquivos estáticos ----------
async function serveStatic(req, res, pathname) {
  let urlPath = pathname;
  if (urlPath === "/" || urlPath === "/index.html") urlPath = "/index.html";
  else if (urlPath === "/adm" || urlPath === "/adm/") {
    res.statusCode = 302;
    res.setHeader("Location", "/index.html#adm");
    return res.end();
  }
  const relative = urlPath.replace(/^\/+/, "");
  const filePath = path.join(PUBLIC_DIR, relative);
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.statusCode = 403;
    return res.end("Proibido");
  }
  try {
    const stat = await fs.stat(filePath);
    if (!stat.isFile()) throw new Error("não é arquivo");
    const ext = path.extname(filePath).toLowerCase();
    res.statusCode = 200;
    res.setHeader("Content-Type", MIME[ext] || "application/octet-stream");
    res.setHeader("Cache-Control", ext === ".html" ? "no-cache" : "public, max-age=86400");
    if (req.method === "HEAD") return res.end();
    const data = await fs.readFile(filePath);
    return res.end(data);
  } catch {
    if (path.extname(urlPath)) {
      res.statusCode = 404;
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      return res.end("Não encontrado");
    }
    // Rota sem extensão desconhecida: serve a loja (SPA simples de uma página)
    try {
      const data = await fs.readFile(path.join(PUBLIC_DIR, "index.html"));
      res.statusCode = 200;
      res.setHeader("Content-Type", MIME[".html"]);
      res.setHeader("Cache-Control", "no-cache");
      return res.end(data);
    } catch {
      res.statusCode = 404;
      return res.end("Não encontrado");
    }
  }
}

// ---------- Servidor ----------
const server = http.createServer(async (req, res) => {
  securityHeaders(res);
  // CORS restrito: nenhuma origem externa é aceita; o site é same-origin.
  // (Sem cabeçalho Access-Control-Allow-Origin, navegadores de outros sites não leem a API.)
  try {
    const url = new URL(req.url || "/", "http://localhost");
    const pathname = url.pathname;

    if (pathname.startsWith("/api/")) {
      await handleApi(req, res, pathname);
      return;
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.statusCode = 405;
      return res.end("Método não permitido");
    }
    await serveStatic(req, res, pathname);
  } catch (e) {
    console.error("[server]", req.method, req.url, e.code || e.message);
    if (!res.headersSent) {
      if (e.status === 413) sendJson(res, 413, { error: "Conteúdo muito grande (máx. ~2 MB por foto)." });
      else if (e.status === 400) sendJson(res, 400, { error: e.message });
      else sendJson(res, 500, { error: "Erro interno do servidor." });
    } else {
      res.end();
    }
  }
});

server.listen(PORT, HOST, async () => {
  console.log(`[server] ouvindo em ${HOST}:${PORT} (NODE_ENV=${process.env.NODE_ENV || "development"})`);
  try {
    await ensureSchema();
    console.log("[server] banco pronto");
  } catch (e) {
    console.error("[server] falha ao preparar o banco:", e.code || e.message);
  }
});
