const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const APP_PORT = process.env.PORT ? Number(process.env.PORT) : 8787;
const NODE_ENV = process.env.NODE_ENV || "development";
const IS_PROD = NODE_ENV === "production";
const DEFAULT_ADMIN_PASS = "Vishv@2709";
const JWT_SECRET = process.env.JWT_SECRET || (IS_PROD ? "" : crypto.randomBytes(48).toString("hex"));
const ADMIN_USER = "vishv";
const ADMIN_PASS = process.env.ADMIN_PASS || (IS_PROD ? "" : DEFAULT_ADMIN_PASS);
const DATABASE_URL = process.env.DATABASE_URL || "";
const BCRYPT_ROUNDS = Math.max(10, Number(process.env.BCRYPT_ROUNDS || 12) || 12);
const CORS_ORIGINS = (process.env.CORS_ORIGINS || "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5500,http://127.0.0.1:5500")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const frontendDir = path.join(__dirname, "..", "PORTABLE");

function isLocalDevOrigin(origin) {
  if (origin === "null") return true;
  try {
    const u = new URL(origin);
    const host = (u.hostname || "").toLowerCase();
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return host === "localhost" || host === "127.0.0.1";
  } catch {
    return false;
  }
}

if (!DATABASE_URL) {
  console.error("[SECURITY] DATABASE_URL is required.");
  process.exit(1);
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

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: IS_PROD ? { rejectUnauthorized: false } : false
});

async function q(sql, params = []) {
  return pool.query(sql, params);
}

async function one(sql, params = []) {
  const { rows } = await q(sql, params);
  return rows[0] || null;
}

async function initDb() {
  await q(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      pass_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      disabled INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS login_logs (
      id BIGSERIAL PRIMARY KEY,
      username TEXT NOT NULL,
      login_time TIMESTAMPTZ NOT NULL,
      ip TEXT,
      user_agent TEXT,
      ok INTEGER NOT NULL
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS user_settings (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      team_mode TEXT NOT NULL DEFAULT 'blue',
      updated_at TIMESTAMPTZ NOT NULL
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS scan_history (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      time TEXT NOT NULL,
      type TEXT NOT NULL,
      target TEXT NOT NULL,
      status TEXT NOT NULL,
      detail TEXT
    );
  `);

  const now = new Date().toISOString();
  const existing = await one("SELECT id FROM users WHERE username=$1", [ADMIN_USER]);
  if (!existing) {
    const passHash = bcrypt.hashSync(ADMIN_PASS, BCRYPT_ROUNDS);
    await q(
      `INSERT INTO users(username,email,pass_hash,role,disabled,created_at,updated_at)
       VALUES($1,$2,$3,'admin',0,$4,$4)`,
      [ADMIN_USER, "vishv@local.admin", passHash, now]
    );
  } else {
    await q(
      "UPDATE users SET role='admin', disabled=0, updated_at=$1 WHERE username=$2",
      [now, ADMIN_USER]
    );
  }
}

function signToken(user) {
  return jwt.sign({ sub: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "30d" });
}

function asyncWrap(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

async function authRequired(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: "missing token" });
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await one(
      "SELECT id,username,email,role,disabled FROM users WHERE id=$1",
      [decoded.sub]
    );
    if (!user || Number(user.disabled) === 1) return res.status(401).json({ error: "user unavailable" });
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

const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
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

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "rate limit exceeded" }
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 80,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "too many admin requests" }
});

app.use("/api", apiLimiter);

app.use("/api/login", authLimiter);
app.use("/api/register", authLimiter);
app.use("/api/admin", adminLimiter);

app.get("/api/health", asyncWrap(async (_req, res) => {
  await q("SELECT 1");
  res.json({ ok: true, dbType: "postgres" });
}));

app.post("/api/register", asyncWrap(async (req, res) => {
  const username = String(req.body.username || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(username)) return res.status(400).json({ error: "invalid username" });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "invalid email" });
  if (password.length < 8) return res.status(400).json({ error: "password too short (min 8)" });

  const exists = await one("SELECT id FROM users WHERE username=$1 OR email=$2", [username, email]);
  if (exists) return res.status(409).json({ error: "username/email exists" });

  const now = new Date().toISOString();
  const passHash = bcrypt.hashSync(password, BCRYPT_ROUNDS);
  await q(
    `INSERT INTO users(username,email,pass_hash,role,disabled,created_at,updated_at)
     VALUES($1,$2,$3,'user',0,$4,$4)`,
    [username, email, passHash, now]
  );
  res.json({ ok: true });
}));

app.post("/api/login", asyncWrap(async (req, res) => {
  const login = String(req.body.login || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "");
  const userAgent = String(req.headers["user-agent"] || "");
  const user = await one(
    `SELECT id,username,email,role,disabled,pass_hash
     FROM users
     WHERE lower(username)=$1 OR lower(email)=$1
     LIMIT 1`,
    [login]
  );

  let ok = 0;
  if (user && Number(user.disabled) !== 1 && bcrypt.compareSync(password, user.pass_hash)) ok = 1;
  await q(
    `INSERT INTO login_logs(username,login_time,ip,user_agent,ok)
     VALUES($1,$2,$3,$4,$5)`,
    [user ? user.username : login, new Date().toISOString(), ip, userAgent, ok]
  );

  if (!ok) return res.status(401).json({ error: user && Number(user.disabled) === 1 ? "account disabled" : "invalid credentials" });
  const token = signToken(user);
  const teamRow = await one("SELECT team_mode FROM user_settings WHERE user_id=$1", [user.id]);
  const team = teamRow?.team_mode || "blue";
  res.json({ ok: true, token, user: { username: user.username, email: user.email, role: user.role }, team });
}));

app.get("/api/me", authRequired, asyncWrap(async (req, res) => {
  const teamRow = await one("SELECT team_mode FROM user_settings WHERE user_id=$1", [req.user.id]);
  const team = teamRow?.team_mode || "blue";
  res.json({ ok: true, user: req.user, team });
}));

app.post("/api/team", authRequired, asyncWrap(async (req, res) => {
  const team = req.body.team === "red" ? "red" : "blue";
  const now = new Date().toISOString();
  await q(
    `INSERT INTO user_settings(user_id,team_mode,updated_at)
     VALUES($1,$2,$3)
     ON CONFLICT(user_id)
     DO UPDATE SET team_mode=EXCLUDED.team_mode, updated_at=EXCLUDED.updated_at`,
    [req.user.id, team, now]
  );
  res.json({ ok: true, team });
}));

app.get("/api/history", authRequired, asyncWrap(async (req, res) => {
  const { rows } = await q(
    `SELECT time,type,target,status,detail
     FROM scan_history
     WHERE user_id=$1
     ORDER BY id DESC
     LIMIT 300`,
    [req.user.id]
  );
  res.json({ ok: true, items: rows });
}));

app.post("/api/history", authRequired, asyncWrap(async (req, res) => {
  const time = String(req.body.time || new Date().toLocaleString());
  const type = String(req.body.type || "").slice(0, 60);
  const target = String(req.body.target || "").slice(0, 200);
  const status = String(req.body.status || "").slice(0, 20);
  const detail = String(req.body.detail || "").slice(0, 1000);
  if (!type || !target || !status) return res.status(400).json({ error: "invalid history payload" });

  await q(
    `INSERT INTO scan_history(user_id,time,type,target,status,detail)
     VALUES($1,$2,$3,$4,$5,$6)`,
    [req.user.id, time, type, target, status, detail]
  );
  res.json({ ok: true });
}));

app.delete("/api/history", authRequired, asyncWrap(async (req, res) => {
  await q("DELETE FROM scan_history WHERE user_id=$1", [req.user.id]);
  res.json({ ok: true });
}));

app.get("/api/admin/users", authRequired, adminRequired, asyncWrap(async (_req, res) => {
  const { rows } = await q(
    `SELECT username,email,role,disabled,created_at
     FROM users
     ORDER BY username ASC`
  );
  res.json({ ok: true, users: rows });
}));

app.get("/api/admin/db-overview", authRequired, adminRequired, asyncWrap(async (_req, res) => {
  const users = await one("SELECT COUNT(*)::int c FROM users");
  const loginLogs = await one("SELECT COUNT(*)::int c FROM login_logs");
  const settings = await one("SELECT COUNT(*)::int c FROM user_settings");
  const history = await one("SELECT COUNT(*)::int c FROM scan_history");
  res.json({
    ok: true,
    dbPath: "postgres",
    counts: {
      users: users.c,
      login_logs: loginLogs.c,
      user_settings: settings.c,
      scan_history: history.c
    }
  });
}));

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

app.get("/api/admin/db-view", asyncWrap(async (req, res) => {
  const ticket = String(req.query.ticket || "");
  const info = dbViewTickets.get(ticket);
  if (!info || info.exp <= Date.now()) return res.status(403).send("Forbidden");
  dbViewTickets.delete(ticket);

  const user = await one(
    "SELECT id,username,email,role,disabled FROM users WHERE id=$1",
    [info.uid]
  );
  if (!user || Number(user.disabled) === 1 || user.username !== ADMIN_USER || user.role !== "admin") {
    return res.status(403).send("Forbidden");
  }

  const users = (await q("SELECT username,email,role,disabled,created_at FROM users ORDER BY username")).rows;
  const logs = (await q("SELECT username,login_time,ip,ok FROM login_logs ORDER BY id DESC LIMIT 100")).rows;
  const history = (await q(`
    SELECT u.username, h.time, h.type, h.target, h.status
    FROM scan_history h
    JOIN users u ON u.id=h.user_id
    ORDER BY h.id DESC
    LIMIT 200
  `)).rows;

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
    const head = `<tr>${headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr>`;
    const body = rows.map((r) => `<tr>${Object.values(r).map((v) => `<td>${esc(v)}</td>`).join("")}</tr>`).join("");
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
    <h1>OSINT Database View (Postgres)</h1>
    <h2>Users</h2>
    ${table(["username","email","role","disabled","created_at"], users)}
    <h2>Recent Login Logs</h2>
    ${table(["username","login_time","ip","ok"], logs)}
    <h2>Recent Scan History</h2>
    ${table(["username","time","type","target","status"], history)}
  </body></html>`;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(html);
}));

app.get("/api/admin/history", authRequired, adminRequired, asyncWrap(async (_req, res) => {
  const { rows } = await q(`
    SELECT u.username, h.time, h.type, h.target, h.status, h.detail
    FROM scan_history h
    JOIN users u ON u.id=h.user_id
    ORDER BY h.id DESC
    LIMIT 1000
  `);
  res.json({ ok: true, items: rows });
}));

app.post("/api/admin/reset-password", authRequired, adminRequired, asyncWrap(async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!username || password.length < 8) return res.status(400).json({ error: "invalid input" });

  const user = await one("SELECT id FROM users WHERE username=$1", [username]);
  if (!user) return res.status(404).json({ error: "user not found" });

  const passHash = bcrypt.hashSync(password, BCRYPT_ROUNDS);
  await q("UPDATE users SET pass_hash=$1, updated_at=$2 WHERE username=$3", [passHash, new Date().toISOString(), username]);
  res.json({ ok: true });
}));

app.post("/api/admin/toggle-user", authRequired, adminRequired, asyncWrap(async (req, res) => {
  const username = String(req.body.username || "").trim();
  if (!username || username === ADMIN_USER) return res.status(400).json({ error: "invalid target" });

  const user = await one("SELECT disabled FROM users WHERE username=$1", [username]);
  if (!user) return res.status(404).json({ error: "user not found" });

  const next = Number(user.disabled) === 1 ? 0 : 1;
  await q("UPDATE users SET disabled=$1, updated_at=$2 WHERE username=$3", [next, new Date().toISOString(), username]);
  res.json({ ok: true, disabled: !!next });
}));

app.post("/api/admin/delete-user", authRequired, adminRequired, asyncWrap(async (req, res) => {
  const username = String(req.body.username || "").trim();
  if (!username || username === ADMIN_USER) return res.status(400).json({ error: "invalid target" });

  const user = await one("SELECT id FROM users WHERE username=$1", [username]);
  if (!user) return res.status(404).json({ error: "user not found" });

  await q("DELETE FROM users WHERE id=$1", [user.id]);
  res.json({ ok: true });
}));

app.use((err, _req, res, _next) => {
  if (String(err?.message || "").includes("CORS blocked")) {
    return res.status(403).json({ error: "CORS blocked" });
  }
  console.error(err);
  return res.status(500).json({ error: "internal server error" });
});

async function start() {
  try {
    await initDb();
    app.listen(APP_PORT, () => {
      console.log(`Backend running on http://localhost:${APP_PORT}`);
      console.log("Database: postgres");
      console.log(`Frontend: http://localhost:${APP_PORT}/index.html`);
    });
  } catch (e) {
    console.error("[FATAL] Could not start backend:", e.message);
    process.exit(1);
  }
}

start();
