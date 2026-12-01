"use strict";
// ORGANITEACHER: servidor propio. Sin dependencias: solo Node 22.5+ (node:sqlite).
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const PUBLIC_DIR = path.join(__dirname, "public");
const SESSION_DAYS = 30;
const MAX_BODY = 512 * 1024;

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, "organiteacher.db"));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    salt BLOB NOT NULL,
    hash BLOB NOT NULL,
    data TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
`);

const q = {
  userByEmail: db.prepare("SELECT * FROM users WHERE email = ?"),
  userById: db.prepare("SELECT id, email, name FROM users WHERE id = ?"),
  insertUser: db.prepare("INSERT INTO users (email, name, salt, hash) VALUES (?, ?, ?, ?)"),
  getData: db.prepare("SELECT data FROM users WHERE id = ?"),
  setData: db.prepare("UPDATE users SET data = ? WHERE id = ?"),
  setName: db.prepare("UPDATE users SET name = ? WHERE id = ?"),
  insertSession: db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)"),
  sessionUser: db.prepare("SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?"),
  deleteSession: db.prepare("DELETE FROM sessions WHERE token_hash = ?"),
  purgeSessions: db.prepare("DELETE FROM sessions WHERE expires_at <= ?"),
};
setInterval(() => q.purgeSessions.run(Date.now()), 3600e3).unref();

// ---------- utilidades ----------
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const scrypt = (pw, salt) => crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 });

function send(res, status, obj, headers = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (!(req.headers["content-type"] || "").startsWith("application/json")) {
      return reject({ status: 415, error: "Se esperaba JSON." });
    }
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject({ status: 413, error: "Los datos son demasiado grandes." }); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}")); }
      catch { reject({ status: 400, error: "JSON no válido." }); }
    });
    req.on("error", () => reject({ status: 400, error: "Petición no válida." }));
  });
}

function cookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

const isSecure = (req) => req.headers["x-forwarded-proto"] === "https" || req.socket.encrypted;

function sessionCookie(req, token, maxAgeSec) {
  return `ot_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}` + (isSecure(req) ? "; Secure" : "");
}

function currentUser(req) {
  const token = cookies(req).ot_session;
  if (!token) return null;
  const s = q.sessionUser.get(sha(token), Date.now());
  return s ? q.userById.get(s.user_id) : null;
}

function startSession(req, res, userId, payload) {
  const token = crypto.randomBytes(32).toString("base64url");
  q.insertSession.run(sha(token), userId, Date.now() + SESSION_DAYS * 864e5);
  send(res, 200, payload, { "Set-Cookie": sessionCookie(req, token, SESSION_DAYS * 86400) });
}

// Limitador sencillo contra fuerza bruta: 10 intentos por 15 min por IP+correo.
const attempts = new Map();
function tooMany(key) {
  const now = Date.now();
  const list = (attempts.get(key) || []).filter((t) => now - t < 15 * 60e3);
  attempts.set(key, list);
  return list.length >= 10;
}
function noteAttempt(key) { attempts.set(key, [...(attempts.get(key) || []), Date.now()]); }
setInterval(() => attempts.clear(), 3600e3).unref();

const validEmail = (e) => typeof e === "string" && e.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

// ---------- API ----------
async function api(req, res, url) {
  const route = `${req.method} ${url.pathname}`;
  const ip = req.headers["x-forwarded-for"]?.split(",")[0].trim() || req.socket.remoteAddress;

  if (route === "POST /api/register") {
    const b = await readJson(req);
    const email = String(b.email || "").trim().toLowerCase();
    const name = String(b.name || "").trim().slice(0, 40);
    const password = String(b.password || "");
    if (!validEmail(email)) return send(res, 400, { error: "Escribe un correo válido." });
    if (!name) return send(res, 400, { error: "Escribe tu nombre." });
    if (password.length < 8 || password.length > 200) return send(res, 400, { error: "La contraseña debe tener al menos 8 caracteres." });
    if (tooMany("reg:" + ip)) return send(res, 429, { error: "Demasiados intentos. Prueba más tarde." });
    noteAttempt("reg:" + ip);
    if (q.userByEmail.get(email)) return send(res, 409, { error: "Ya existe una cuenta con ese correo." });
    const salt = crypto.randomBytes(16);
    const info = q.insertUser.run(email, name, salt, scrypt(password, salt));
    return startSession(req, res, Number(info.lastInsertRowid), { user: { email, name } });
  }

  if (route === "POST /api/login") {
    const b = await readJson(req);
    const email = String(b.email || "").trim().toLowerCase();
    const password = String(b.password || "");
    const key = "login:" + ip + ":" + email;
    if (tooMany(key)) return send(res, 429, { error: "Demasiados intentos. Prueba en 15 minutos." });
    const u = q.userByEmail.get(email);
    // Se calcula el hash aunque el usuario no exista, para no revelar qué correos están registrados.
    const hash = scrypt(password.slice(0, 200), u ? u.salt : Buffer.alloc(16));
    if (!u || !crypto.timingSafeEqual(hash, u.hash)) {
      noteAttempt(key);
      return send(res, 401, { error: "Correo o contraseña incorrectos." });
    }
    return startSession(req, res, u.id, { user: { email: u.email, name: u.name } });
  }

  if (route === "POST /api/logout") {
    const token = cookies(req).ot_session;
    if (token) q.deleteSession.run(sha(token));
    return send(res, 200, { ok: true }, { "Set-Cookie": sessionCookie(req, "", 0) });
  }

  const user = currentUser(req);
  if (route === "GET /api/me") {
    return user ? send(res, 200, { user: { email: user.email, name: user.name } }) : send(res, 401, { error: "Sin sesión." });
  }
  if (!url.pathname.startsWith("/api/")) return false;
  if (!user) return send(res, 401, { error: "Inicia sesión." });

  if (route === "GET /api/data") {
    const row = q.getData.get(user.id);
    return send(res, 200, { data: row && row.data ? JSON.parse(row.data) : null });
  }
  if (route === "PUT /api/data") {
    const b = await readJson(req);
    if (!b || typeof b !== "object" || Array.isArray(b) || !Array.isArray(b.groups) || !Array.isArray(b.tasks)) {
      return send(res, 400, { error: "Datos no válidos." });
    }
    q.setData.run(JSON.stringify(b), user.id);
    if (b.profile && typeof b.profile.display === "string" && b.profile.display.trim()) {
      q.setName.run(b.profile.display.trim().slice(0, 40), user.id);
    }
    return send(res, 200, { ok: true });
  }
  return send(res, 404, { error: "No existe." });
}

// ---------- archivos estáticos ----------
const TYPES = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon" };
const SEC = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "same-origin",
  "Content-Security-Policy":
    "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
};

function serveStatic(req, res, url) {
  if (req.method !== "GET" && req.method !== "HEAD") { res.writeHead(405); return res.end(); }
  const rel = url.pathname === "/" ? "index.html" : decodeURIComponent(url.pathname).replace(/^\/+/, "");
  const file = path.resolve(PUBLIC_DIR, rel);
  if (file !== PUBLIC_DIR && !file.startsWith(PUBLIC_DIR + path.sep)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, SEC); return res.end("No encontrado"); }
    res.writeHead(200, { ...SEC, "Content-Type": TYPES[path.extname(file)] || "application/octet-stream", "Cache-Control": "no-cache" });
    res.end(req.method === "HEAD" ? undefined : buf);
  });
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname.startsWith("/api/")) {
      const r = await api(req, res, url);
      if (r === false) send(res, 404, { error: "No existe." });
    } else {
      serveStatic(req, res, url);
    }
  } catch (e) {
    if (e && e.status) return send(res, e.status, { error: e.error });
    console.error(e);
    send(res, 500, { error: "Error del servidor." });
  }
}).listen(PORT, () => console.log(`ORGANITEACHER escuchando en http://localhost:${PORT}`));
