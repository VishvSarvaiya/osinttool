const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");

const APP_PORT = process.env.PORT ? Number(process.env.PORT) : 8787;
const NODE_ENV = process.env.NODE_ENV || "development";
const IS_PROD = NODE_ENV === "production";
const DEFAULT_ADMIN_PASS = "Vishv@2709";
const JWT_SECRET = process.env.JWT_SECRET || (IS_PROD ? "" : crypto.randomBytes(48).toString("hex"));
const ADMIN_USER = "vishv";
const ADMIN_PASS = process.env.ADMIN_PASS || (IS_PROD ? "" : DEFAULT_ADMIN_PASS);
const BCRYPT_ROUNDS = Math.max(10, Number(process.env.BCRYPT_ROUNDS || 12) || 12);
const CORS_ORIGINS = (process.env.CORS_ORIGINS || "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5500,http://127.0.0.1:5500")
  .split(",")
  .map(s => s.trim())
  .filter(Boolean);

function isLocalDevOrigin(origin) {
  if (origin === "null") return true; // file:// pages send Origin: null
  try {
    const u = new URL(origin);
    const host = (u.hostname || "").toLowerCase();
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return host === "localhost" || host === "127.0.0.1";
  } catch {
    return false;
  }
}

if (!JWT_SECRET) {
  console.error("[SECURITY] JWT_SECRET is required in production.");
  process.exit(1);
} else if (!process.env.JWT_SECRET) {
  console.warn("[SECURITY] JWT_SECRET is not set. Using random in-memory secret for this run only.");
}
if (!ADMIN_PASS) {
  console.error("[SECURITY] ADMIN_PASS is required in production.");
  process.exit(1);
} else if (ADMIN_PASS === DEFAULT_ADMIN_PASS) {
  console.warn("[SECURITY] ADMIN_PASS is using default value. Set ADMIN_PASS in environment.");
}
if (IS_PROD && CORS_ORIGINS.length === 0) {
  console.error("[SECURITY] CORS_ORIGINS must be set in production.");
  process.exit(1);
}

const dataDir = path.join(__dirname, "data");
const frontendDir = path.join(__dirname, "..", "PORTABLE");
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
const dbPath = path.join(dataDir, "osint.db");
const db = new Database(dbPath);

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  pass_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  login_time TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT,
  ok INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_settings (
  user_id INTEGER PRIMARY KEY,
  team_mode TEXT NOT NULL DEFAULT 'blue',
  updated_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS scan_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  time TEXT NOT NULL,
  type TEXT NOT NULL,
  target TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
`);

function seedAdmin() {
  const now = new Date().toISOString();
  const existing = db.prepare("SELECT id FROM users WHERE username=?").get(ADMIN_USER);
  if (!existing) {
    const passHash = bcrypt.hashSync(ADMIN_PASS, BCRYPT_ROUNDS);
    db.prepare(`
      INSERT INTO users(username,email,pass_hash,role,disabled,created_at,updated_at)
      VALUES(?,?,?,?,0,?,?)
    `).run(ADMIN_USER, "vishv@local.admin", passHash, "admin", now, now);
  } else {
    db.prepare("UPDATE users SET role='admin', disabled=0, updated_at=? WHERE username=?").run(now, ADMIN_USER);
  }
}
seedAdmin();

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin(origin, cb) {
    if (!origin) return cb(null, true);
    if (CORS_ORIGINS.includes(origin)) return cb(null, true);
    if (!IS_PROD && isLocalDevOrigin(origin)) return cb(null, true);
    return cb(new Error("CORS blocked"));
  }
}));
app.use(express.json({ limit: "1mb" }));
app.use(express.static(frontendDir));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "too many attempts, try later" }
});

app.use("/api/login", authLimiter);
app.use("/api/register", authLimiter);

function signToken(user) {
  return jwt.sign(
    { sub: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: "30d" }
  );
}

function authRequired(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: "missing token" });
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = db.prepare("SELECT id,username,email,role,disabled FROM users WHERE id=?").get(decoded.sub);
    if (!user || user.disabled) return res.status(401).json({ error: "user unavailable" });
    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: "invalid token" });
  }
}

function adminRequired(req, res, next) {
  if (req.user && req.user.username === ADMIN_USER && req.user.role === "admin") return next();
  return res.status(403).json({ error: "admin only" });
}

function decodeToken(token) {
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = db.prepare("SELECT id,username,email,role,disabled FROM users WHERE id=?").get(decoded.sub);
    if (!user || user.disabled) return null;
    return user;
  } catch {
    return null;
  }
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, dbPath });
});

app.post("/api/register", (req, res) => {
  const username = String(req.body.username || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(username)) return res.status(400).json({ error: "invalid username" });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "invalid email" });
  if (password.length < 8) return res.status(400).json({ error: "password too short (min 8)" });
  const exists = db.prepare("SELECT id FROM users WHERE username=? OR email=?").get(username, email);
  if (exists) return res.status(409).json({ error: "username/email exists" });
  const now = new Date().toISOString();
  const passHash = bcrypt.hashSync(password, BCRYPT_ROUNDS);
  db.prepare(`
    INSERT INTO users(username,email,pass_hash,role,disabled,created_at,updated_at)
    VALUES(?,?,?,?,0,?,?)
  `).run(username, email, passHash, "user", now, now);
  res.json({ ok: true });
});

app.post("/api/login", (req, res) => {
  const login = String(req.body.login || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress || "";
  const userAgent = req.headers["user-agent"] || "";
  const user = db.prepare(`
    SELECT id,username,email,role,disabled,pass_hash
    FROM users
    WHERE lower(username)=? OR lower(email)=?
  `).get(login, login);
  let ok = 0;
  if (user && !user.disabled && bcrypt.compareSync(password, user.pass_hash)) ok = 1;
  db.prepare(`
    INSERT INTO login_logs(username,login_time,ip,user_agent,ok)
    VALUES(?,?,?,?,?)
  `).run(user ? user.username : login, new Date().toISOString(), String(ip), String(userAgent), ok);
  if (!ok) return res.status(401).json({ error: user && user.disabled ? "account disabled" : "invalid credentials" });
  const token = signToken(user);
  const team = db.prepare("SELECT team_mode FROM user_settings WHERE user_id=?").get(user.id)?.team_mode || "blue";
  res.json({ ok: true, token, user: { username: user.username, email: user.email, role: user.role }, team });
});

app.get("/api/me", authRequired, (req, res) => {
  const team = db.prepare("SELECT team_mode FROM user_settings WHERE user_id=?").get(req.user.id)?.team_mode || "blue";
  res.json({ ok: true, user: req.user, team });
});

app.post("/api/team", authRequired, (req, res) => {
  const team = req.body.team === "red" ? "red" : "blue";
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO user_settings(user_id,team_mode,updated_at)
    VALUES(?,?,?)
    ON CONFLICT(user_id) DO UPDATE SET team_mode=excluded.team_mode, updated_at=excluded.updated_at
  `).run(req.user.id, team, now);
  res.json({ ok: true, team });
});

app.get("/api/history", authRequired, (req, res) => {
  const rows = db.prepare(`
    SELECT time,type,target,status,detail
    FROM scan_history WHERE user_id=?
    ORDER BY id DESC LIMIT 300
  `).all(req.user.id);
  res.json({ ok: true, items: rows });
});

app.post("/api/history", authRequired, (req, res) => {
  const time = String(req.body.time || new Date().toLocaleString());
  const type = String(req.body.type || "").slice(0, 60);
  const target = String(req.body.target || "").slice(0, 200);
  const status = String(req.body.status || "").slice(0, 20);
  const detail = String(req.body.detail || "").slice(0, 1000);
  if (!type || !target || !status) return res.status(400).json({ error: "invalid history payload" });
  db.prepare(`
    INSERT INTO scan_history(user_id,time,type,target,status,detail)
    VALUES(?,?,?,?,?,?)
  `).run(req.user.id, time, type, target, status, detail);
  res.json({ ok: true });
});

app.delete("/api/history", authRequired, (req, res) => {
  db.prepare("DELETE FROM scan_history WHERE user_id=?").run(req.user.id);
  res.json({ ok: true });
});

app.get("/api/admin/users", authRequired, adminRequired, (_req, res) => {
  const rows = db.prepare(`
    SELECT username,email,role,disabled,created_at
    FROM users ORDER BY username ASC
  `).all();
  res.json({ ok: true, users: rows });
});

app.get("/api/admin/db-overview", authRequired, adminRequired, (_req, res) => {
  const counts = {
    users: db.prepare("SELECT COUNT(*) c FROM users").get().c,
    login_logs: db.prepare("SELECT COUNT(*) c FROM login_logs").get().c,
    user_settings: db.prepare("SELECT COUNT(*) c FROM user_settings").get().c,
    scan_history: db.prepare("SELECT COUNT(*) c FROM scan_history").get().c
  };
  res.json({ ok: true, dbPath, counts });
});

const dbViewTickets = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of dbViewTickets.entries()) {
    if (v.exp <= now) dbViewTickets.delete(k);
  }
}, 30_000);

app.post("/api/admin/db-view-ticket", authRequired, adminRequired, (req, res) => {
  const ticket = crypto.randomBytes(24).toString("hex");
  dbViewTickets.set(ticket, { uid: req.user.id, exp: Date.now() + 60_000 });
  res.json({ ok: true, url: `/api/admin/db-view?ticket=${ticket}` });
});

app.get("/api/admin/db-view", (req, res) => {
  const ticket = String(req.query.ticket || "");
  const info = dbViewTickets.get(ticket);
  if (!info || info.exp <= Date.now()) {
    return res.status(403).send("Forbidden");
  }
  dbViewTickets.delete(ticket);
  const user = db.prepare("SELECT id,username,email,role,disabled FROM users WHERE id=?").get(info.uid);
  if (!user || user.disabled || user.username !== ADMIN_USER || user.role !== "admin") return res.status(403).send("Forbidden");

  const users = db.prepare("SELECT username,email,role,disabled,created_at FROM users ORDER BY username").all();
  const logs = db.prepare("SELECT username,login_time,ip,ok FROM login_logs ORDER BY id DESC LIMIT 100").all();
  const history = db.prepare(`
    SELECT u.username, h.time, h.type, h.target, h.status
    FROM scan_history h
    JOIN users u ON u.id=h.user_id
    ORDER BY h.id DESC
    LIMIT 200
  `).all();

  function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, (m) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      "\"": "&quot;",
      "'": "&#39;"
    }[m]));
  }
  function table(headers, rows) {
    const head = `<tr>${headers.map(h => `<th>${esc(h)}</th>`).join("")}</tr>`;
    const body = rows.map(r => `<tr>${Object.values(r).map(v => `<td>${esc(v)}</td>`).join("")}</tr>`).join("");
    return `<table border="1" cellspacing="0" cellpadding="6">${head}${body}</table>`;
  }

  const html = `
  <html><head><title>OSINT DB View</title>
  <style>
    body{font-family:monospace;background:#0b1220;color:#d9ebff;padding:16px}
    h2{margin-top:20px}
    table{width:100%;background:#071021;border-color:#234}
    th{background:#10243f}
    td,th{font-size:12px}
  </style></head><body>
    <h1>OSINT Database View</h1>
    <div>DB: ${esc(dbPath)}</div>
    <h2>Users</h2>
    ${table(["username","email","role","disabled","created_at"], users)}
    <h2>Recent Login Logs</h2>
    ${table(["username","login_time","ip","ok"], logs)}
    <h2>Recent Scan History</h2>
    ${table(["username","time","type","target","status"], history)}
  </body></html>`;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(html);
});

app.get("/api/admin/history", authRequired, adminRequired, (_req, res) => {
  const rows = db.prepare(`
    SELECT u.username, h.time, h.type, h.target, h.status, h.detail
    FROM scan_history h
    JOIN users u ON u.id=h.user_id
    ORDER BY h.id DESC
    LIMIT 1000
  `).all();
  res.json({ ok: true, items: rows });
});

app.post("/api/admin/reset-password", authRequired, adminRequired, (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!username || password.length < 6) return res.status(400).json({ error: "invalid input" });
  const user = db.prepare("SELECT id FROM users WHERE username=?").get(username);
  if (!user) return res.status(404).json({ error: "user not found" });
  const passHash = bcrypt.hashSync(password, BCRYPT_ROUNDS);
  db.prepare("UPDATE users SET pass_hash=?, updated_at=? WHERE username=?")
    .run(passHash, new Date().toISOString(), username);
  res.json({ ok: true });
});

app.post("/api/admin/toggle-user", authRequired, adminRequired, (req, res) => {
  const username = String(req.body.username || "").trim();
  if (!username || username === ADMIN_USER) return res.status(400).json({ error: "invalid target" });
  const user = db.prepare("SELECT disabled FROM users WHERE username=?").get(username);
  if (!user) return res.status(404).json({ error: "user not found" });
  const next = user.disabled ? 0 : 1;
  db.prepare("UPDATE users SET disabled=?, updated_at=? WHERE username=?")
    .run(next, new Date().toISOString(), username);
  res.json({ ok: true, disabled: !!next });
});

app.post("/api/admin/delete-user", authRequired, adminRequired, (req, res) => {
  const username = String(req.body.username || "").trim();
  if (!username || username === ADMIN_USER) return res.status(400).json({ error: "invalid target" });
  const user = db.prepare("SELECT id FROM users WHERE username=?").get(username);
  if (!user) return res.status(404).json({ error: "user not found" });
  db.prepare("DELETE FROM scan_history WHERE user_id=?").run(user.id);
  db.prepare("DELETE FROM user_settings WHERE user_id=?").run(user.id);
  db.prepare("DELETE FROM users WHERE id=?").run(user.id);
  res.json({ ok: true });
});

app.listen(APP_PORT, () => {
  console.log(`Backend running on http://localhost:${APP_PORT}`);
  console.log(`SQLite DB: ${dbPath}`);
  console.log(`Frontend: http://localhost:${APP_PORT}/index.html`);
});
