// Utilidades de segurança do servidor (sem dependências externas).
import crypto from "node:crypto";

export const SESSION_COOKIE = "gt_admin_session";
export const CSRF_COOKIE = "gt_csrf";
export const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 horas

// ---------- Hash de senha (scrypt, formato salgado) ----------
export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$8$1$${salt.toString("base64")}$${key.toString("base64")}`;
}

export function verifyPassword(password, stored) {
  try {
    const parts = String(stored || "").split("$");
    if (parts.length !== 6 || parts[0] !== "scrypt") return false;
    const [, n, r, p, saltB64, hashB64] = parts;
    const salt = Buffer.from(saltB64, "base64");
    const expected = Buffer.from(hashB64, "base64");
    const key = crypto.scryptSync(String(password), salt, expected.length, {
      N: Number(n), r: Number(r), p: Number(p),
    });
    return key.length === expected.length && crypto.timingSafeEqual(key, expected);
  } catch {
    return false;
  }
}

// Hash "fantasma" para gastar o mesmo tempo quando o usuário não existe (anti-enumeração).
const DUMMY_HASH = hashPassword(crypto.randomBytes(32).toString("hex"));
export function verifyDummy(password) {
  verifyPassword(password, DUMMY_HASH);
  return false;
}

// ---------- Assinatura HMAC (sessão e tokens) ----------
export function signValue(payloadObj, secret) {
  const body = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", String(secret)).update(body).digest("base64url");
  return `${body}.${sig}`;
}

export function verifySigned(value, secret) {
  try {
    const [body, sig] = String(value || "").split(".");
    if (!body || !sig) return null;
    const expected = crypto.createHmac("sha256", String(secret)).update(body).digest("base64url");
    const a = Buffer.from(sig), b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

// ---------- Tokens opacos (sessão no banco, redefinição) ----------
export const newToken = () => crypto.randomBytes(32).toString("base64url");
export const tokenHash = t => crypto.createHash("sha256").update(String(t)).digest("hex");

// ---------- CSRF (token duplo cookie, comparado em tempo constante) ----------
export function csrfMatches(cookieVal, headerVal) {
  if (!cookieVal || !headerVal) return false;
  const a = Buffer.from(String(cookieVal)), b = Buffer.from(String(headerVal));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---------- Rate limiting em memória (janela fixa por chave) ----------
export class RateLimiter {
  constructor(max, windowMs) {
    this.max = max;
    this.windowMs = windowMs;
    this.buckets = new Map();
  }
  take(key, now = Date.now()) {
    const start = Math.floor(now / this.windowMs) * this.windowMs;
    let bucket = this.buckets.get(key);
    if (!bucket || bucket.start !== start) {
      bucket = { start, count: 0 };
      this.buckets.set(key, bucket);
    }
    bucket.count += 1;
    if (this.buckets.size > 10000) { // limpeza oportunista
      for (const [k, v] of this.buckets) if (v.start !== start) this.buckets.delete(k);
    }
    return bucket.count <= this.max;
  }
}

// ---------- Cookies ----------
export function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) { try { out[k] = decodeURIComponent(v); } catch { out[k] = v; } }
  }
  return out;
}

export function cookieHeader(name, value, { maxAge, httpOnly = true } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/"];
  if (httpOnly) parts.push("HttpOnly");
  parts.push("Secure", "SameSite=None");
  if (maxAge !== undefined) parts.push(`Max-Age=${Math.floor(maxAge)}`);
  return parts.join("; ");
}

export function clearCookieHeader(name) {
  return `${name}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0`;
}

// ---------- Origem pública / HTTPS ----------
export function publicOrigin(req) {
  // Origem configurada explicitamente tem prioridade (protege contra Host-header poisoning).
  const configured = String(process.env.PUBLIC_ORIGIN || process.env.APP_URL || "").trim().replace(/\/$/, "");
  if (/^https?:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?$/.test(configured)) return configured;
  const rawHost = (req.headers["x-original-host"] || req.headers["x-forwarded-host"] || req.headers.host || "")
    .split(",")[0].trim().toLowerCase();
  // Host precisa ser um nome de host simples (sem @, /, espaços ou credenciais).
  if (!/^[a-z0-9.-]+(?::\d{1,5})?$/.test(rawHost)) return "";
  const host = rawHost.replace(/:443$/, "");
  if (host !== "localhost" && !host.includes(".")) return "";
  if (host.includes("..") || host.startsWith(".") || host.endsWith(".") || host.startsWith("-") || host.endsWith("-")) return "";
  const proto = (req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
  const scheme = (proto === "https" || proto === "http") ? proto : (req.headers["x-original-host"] ? "https" : "http");
  return `${scheme}://${host}`;
}

// Defesa em profundidade contra CSRF de sites terceiros: se o navegador enviou
// o cabeçalho Origin, ele precisa coincidir com a origem pública do site.
// (Clientes sem Origin — ex.: testes/curl — não são bloqueados por isto.)
export function originOk(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const o = new URL(origin);
    const pub = publicOrigin(req);
    if (pub) return o.origin === pub;
    return o.host === String(req.headers.host || "").toLowerCase();
  } catch {
    return false;
  }
}

export function clientIp(req) {
  // Aceita apenas tokens com cara de IP; senão usa o endereço da conexão
  // (evita que um X-Forwarded-For inventado vire a chave do rate limiting).
  const parts = String(req.headers["x-forwarded-for"] || "").split(",").map(s => s.trim()).filter(Boolean);
  const ipOk = v => /^[0-9a-fA-F:.]+$/.test(v) && (v.includes(".") || v.includes(":"));
  const fwd = parts.find(ipOk) || "";
  return fwd || req.socket?.remoteAddress || "desconhecido";
}
