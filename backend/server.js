const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const { Resend } = require("resend");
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
const BACKEND_PUBLIC_URL = process.env.BACKEND_PUBLIC_URL || `http://localhost:${APP_PORT}`;
const FRONTEND_PUBLIC_URL = process.env.FRONTEND_PUBLIC_URL || BACKEND_PUBLIC_URL;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || "";
const GITHUB_CLIENT_ID = process.env.GITHUB_CLIENT_ID || "";
const GITHUB_CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET || "";
const GEMINI_API_KEY = process.env.GEMINI_API_KEY || "";
const GEMINI_MODEL = process.env.GEMINI_MODEL || "gemini-2.5-flash";
const RESEND_API_KEY = process.env.RESEND_API_KEY || "";
const MAIL_FROM = process.env.MAIL_FROM || process.env.SMTP_FROM || "onboarding@resend.dev";
const SMTP_HOST = process.env.SMTP_HOST || "";
const SMTP_PORT = process.env.SMTP_PORT ? Number(process.env.SMTP_PORT) : 587;
const SMTP_USER = process.env.SMTP_USER || "";
const SMTP_PASS = process.env.SMTP_PASS || "";
const SMTP_FROM = process.env.SMTP_FROM || SMTP_USER || "";
const SMTP_SECURE = String(process.env.SMTP_SECURE || "").toLowerCase() === "true";
const CORS_ORIGINS = (process.env.CORS_ORIGINS || "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5500,http://127.0.0.1:5500")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const frontendDir = path.join(__dirname, "..", "PORTABLE");
const INTEL_HTTP_TIMEOUT_MS = Math.max(2000, Number(process.env.INTEL_HTTP_TIMEOUT_MS || 7000) || 7000);
const INTEL_FEED_TTL_MS = Math.max(60_000, Number(process.env.INTEL_FEED_TTL_MS || 10 * 60 * 1000) || (10 * 60 * 1000));
const intelFeedCache = {
  loadedAt: 0,
  maliciousIps: new Set(),
  botnetIps: new Set(),
  phishingDomains: new Set(),
  sourceStats: { maliciousIps: 0, botnetIps: 0, phishingDomains: 0 }
};
const oauthStates = new Map();
const adminAiState = new Map();
let mailTransport = null;
let resendClient = null;
const ADMIN_BOT_NAME = "NEXUS SENTINEL";

function originFromUrl(value) {
  try {
    return new URL(String(value || "").trim()).origin;
  } catch (_e) {
    return "";
  }
}

const ALLOWED_ORIGINS = Array.from(new Set([
  ...CORS_ORIGINS,
  "https://osinttool.vercel.app",
  "https://osinttool-i1yw52pjn-vishvsarvaiyas-projects.vercel.app",
  originFromUrl(BACKEND_PUBLIC_URL),
  originFromUrl(FRONTEND_PUBLIC_URL)
].filter(Boolean)));

function isTrustedPreviewOrigin(origin) {
  try {
    const target = new URL(String(origin || "").trim());
    const host = String(target.hostname || "").toLowerCase();
    const front = new URL(FRONTEND_PUBLIC_URL);
    const frontHost = String(front.hostname || "").toLowerCase();
    if (!host || !frontHost) return false;
    if (host === frontHost) return true;

    if (frontHost.endsWith(".vercel.app")) {
      const projectName = frontHost.split(".")[0];
      if (!projectName) return false;
      return host.endsWith(".vercel.app") && host.startsWith(projectName + "-");
    }

    if (frontHost.endsWith(".netlify.app")) {
      const siteName = frontHost.split(".")[0];
      if (!siteName) return false;
      return host === frontHost || host.endsWith("--" + siteName + ".netlify.app");
    }
    return false;
  } catch (_e) {
    return false;
  }
}

function resendEnabled() {
  return !!RESEND_API_KEY;
}

function getResendClient() {
  if (!resendEnabled()) return null;
  if (!resendClient) resendClient = new Resend(RESEND_API_KEY);
  return resendClient;
}

function geminiEnabled() {
  return !!GEMINI_API_KEY;
}

function smtpEnabled() {
  return !!(SMTP_HOST && SMTP_PORT && SMTP_USER && SMTP_PASS && SMTP_FROM);
}

function getMailTransport() {
  if (!smtpEnabled()) return null;
  if (!mailTransport) {
    mailTransport = nodemailer.createTransport({
      host: SMTP_HOST,
      port: SMTP_PORT,
      secure: SMTP_SECURE,
      auth: {
        user: SMTP_USER,
        pass: SMTP_PASS
      }
    });
  }
  return mailTransport;
}

async function sendWelcomeEmail({ email, username, provider }) {
  const signInMethod = provider === "google" ? "Google" : provider === "github" ? "GitHub" : "email and password";
  const html = `
    <div style="font-family:Arial,sans-serif;background:#06111f;color:#e8f3ff;padding:24px">
      <div style="max-width:680px;margin:0 auto;background:#0b1c31;border:1px solid #18436f;border-radius:14px;padding:28px">
        <h1 style="margin:0 0 12px;color:#79beff;">Welcome to OSINT RED TEAM PRO</h1>
        <p style="margin:0 0 14px;line-height:1.6;">Hello ${username},</p>
        <p style="margin:0 0 14px;line-height:1.6;">Your account is now active. This platform gives you access to curated OSINT, reconnaissance, threat intelligence, reporting, and monitoring workflows built for security operations and authorized assessments.</p>
        <p style="margin:0 0 14px;line-height:1.6;">Current sign-in method: <strong>${signInMethod}</strong>.</p>
        <p style="margin:0;line-height:1.6;">If you signed in with Google or GitHub, you can open <strong>Account Security</strong> after login and set a local password for future username/password sign-in.</p>
      </div>
    </div>
  `;
  const subject = "Welcome to OSINT RED TEAM PRO";
  const text = `Hello ${username},\n\nWelcome to OSINT RED TEAM PRO.\n\nYour account is active and gives you access to curated OSINT, reconnaissance, threat intelligence, reporting, and monitoring workflows built for security operations and authorized assessments.\n\nCurrent sign-in method: ${signInMethod}.\n\nIf you signed in with Google or GitHub, open Account Security after login to set a local password for future username/password sign-in.`;
  const resend = getResendClient();
  if (resend) {
    await resend.emails.send({
      from: MAIL_FROM,
      to: email,
      subject,
      text,
      html
    });
    return true;
  }
  const transport = getMailTransport();
  if (!transport) return false;
  await transport.sendMail({ from: SMTP_FROM, to: email, subject, text, html });
  return true;
}

async function lookupLoginLocation(ip) {
  const value = normalizeIp(ip);
  if (!value || isPrivateIp(value) || !isIPv4(value)) return "Private or local network";
  try {
    const data = await fetchJsonWithTimeout(`https://ipwho.is/${encodeURIComponent(value)}`);
    if (data && data.success !== false) {
      const parts = [data.city, data.region, data.country].filter(Boolean);
      if (parts.length) return parts.join(", ");
    }
  } catch {
    // best effort only
  }
  return "Location unavailable";
}

async function sendLoginAlertEmail({ email, username, ip, userAgent, provider }) {
  const cleanIp = normalizeIp(ip) || "Unknown IP";
  const location = await lookupLoginLocation(cleanIp);
  const method = provider === "google" ? "Google" : provider === "github" ? "GitHub" : "email/password";
  const when = new Date().toLocaleString("en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
    timeZone: "UTC",
    timeZoneName: "short"
  });
  const html = `
    <div style="font-family:Arial,sans-serif;background:#06111f;color:#e8f3ff;padding:24px">
      <div style="max-width:680px;margin:0 auto;background:#0b1c31;border:1px solid #18436f;border-radius:14px;padding:28px">
        <h1 style="margin:0 0 12px;color:#79beff;">New Login Detected</h1>
        <p style="margin:0 0 14px;line-height:1.6;">Hello ${username},</p>
        <p style="margin:0 0 14px;line-height:1.6;">Your OSINT RED TEAM PRO account was just used to sign in.</p>
        <table style="width:100%;border-collapse:collapse;margin-top:12px">
          <tr><td style="padding:8px;border-bottom:1px solid #173654;">Time</td><td style="padding:8px;border-bottom:1px solid #173654;">${when}</td></tr>
          <tr><td style="padding:8px;border-bottom:1px solid #173654;">Method</td><td style="padding:8px;border-bottom:1px solid #173654;">${method}</td></tr>
          <tr><td style="padding:8px;border-bottom:1px solid #173654;">IP</td><td style="padding:8px;border-bottom:1px solid #173654;">${cleanIp}</td></tr>
          <tr><td style="padding:8px;border-bottom:1px solid #173654;">Location</td><td style="padding:8px;border-bottom:1px solid #173654;">${location}</td></tr>
          <tr><td style="padding:8px;">Device / Browser</td><td style="padding:8px;">${String(userAgent || "Unknown device")}</td></tr>
        </table>
        <p style="margin:16px 0 0;line-height:1.6;">If this was not you, change your password immediately and review recent account activity.</p>
      </div>
    </div>
  `;
  const subject = "OSINT RED TEAM PRO login alert";
  const text = `Hello ${username},\n\nYour account was just used to sign in.\n\nTime: ${when}\nMethod: ${method}\nIP: ${cleanIp}\nLocation: ${location}\nDevice / Browser: ${String(userAgent || "Unknown device")}\n\nIf this was not you, change your password immediately and review recent account activity.`;
  const resend = getResendClient();
  if (resend) {
    await resend.emails.send({
      from: MAIL_FROM,
      to: email,
      subject,
      text,
      html
    });
    return true;
  }
  const transport = getMailTransport();
  if (!transport) return false;
  await transport.sendMail({ from: SMTP_FROM, to: email, subject, text, html });
  return true;
}

function extractGeminiText(data) {
  const candidates = Array.isArray(data?.candidates) ? data.candidates : [];
  for (const candidate of candidates) {
    const parts = Array.isArray(candidate?.content?.parts) ? candidate.content.parts : [];
    const text = parts.map((p) => String(p?.text || "")).join("").trim();
    if (text) return text;
  }
  return "";
}

async function callGeminiText(prompt, systemInstruction = "") {
  if (!geminiEnabled()) {
    throw new Error("Gemini API is not configured");
  }
  const body = {
    contents: [{ role: "user", parts: [{ text: prompt }] }],
    generationConfig: {
      temperature: 0.3,
      maxOutputTokens: 1400
    }
  };
  if (systemInstruction) {
    body.systemInstruction = { parts: [{ text: systemInstruction }] };
  }
  const data = await fetchJsonWithTimeout(
    `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(GEMINI_MODEL)}:generateContent`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": GEMINI_API_KEY
      },
      body: JSON.stringify(body)
    }
  );
  const text = extractGeminiText(data);
  if (!text) throw new Error("Gemini returned empty content");
  return text;
}

async function resolveDomainToIp(domain) {
  const host = normalizeHost(domain);
  if (!host) return "";
  if (isIPv4(host)) return host;
  const dns = await fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`).catch(() => ({}));
  const answers = Array.isArray(dns?.Answer) ? dns.Answer : [];
  const row = answers.find((x) => isIPv4(String(x?.data || "").trim()));
  return row ? String(row.data).trim() : "";
}

async function collectAiDns(host) {
  const [aResp, aaaaResp, mxResp, nsResp, txtResp] = await Promise.all([
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`).catch(() => ({})),
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=AAAA`).catch(() => ({})),
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=MX`).catch(() => ({})),
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=NS`).catch(() => ({})),
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(host)}&type=TXT`).catch(() => ({}))
  ]);
  const mapAnswers = (resp) => (Array.isArray(resp?.Answer) ? resp.Answer.map((x) => String(x?.data || "").trim()).filter(Boolean) : []);
  return {
    a: mapAnswers(aResp),
    aaaa: mapAnswers(aaaaResp),
    mx: mapAnswers(mxResp),
    ns: mapAnswers(nsResp),
    txt: mapAnswers(txtResp).slice(0, 12)
  };
}

async function collectAiWhois(host) {
  const domain = normalizeHost(host);
  const data = await fetchJsonWithTimeout(`https://rdap.org/domain/${encodeURIComponent(domain)}`).catch(() => ({}));
  const events = Array.isArray(data?.events) ? data.events : [];
  const registrars = Array.isArray(data?.entities) ? data.entities : [];
  const registrar = registrars.find((e) => Array.isArray(e?.roles) && e.roles.includes("registrar"));
  return {
    handle: String(data?.handle || ""),
    ldhName: String(data?.ldhName || domain),
    status: Array.isArray(data?.status) ? data.status : [],
    registrar: String(registrar?.vcardArray?.[1]?.find?.((x) => x?.[0] === "fn")?.[3] || ""),
    created: String(events.find((e) => e?.eventAction === "registration")?.eventDate || ""),
    expires: String(events.find((e) => e?.eventAction === "expiration")?.eventDate || "")
  };
}

async function collectAiSubdomains(host) {
  const rows = await fetchJsonWithTimeout(`https://crt.sh/?q=%25.${encodeURIComponent(host)}&output=json`).catch(() => []);
  const names = new Set();
  if (Array.isArray(rows)) {
    rows.slice(0, 400).forEach((row) => {
      String(row?.name_value || "")
        .split(/\n+/)
        .map((x) => x.replace(/^\*\./, "").trim().toLowerCase())
        .filter((x) => x && x.endsWith(host))
        .forEach((x) => names.add(x));
    });
  }
  return Array.from(names).sort().slice(0, 120);
}

async function collectAiPorts(host) {
  const ip = await resolveDomainToIp(host);
  if (!ip) return { ip: "", ports: [], vulns: [] };
  const data = await fetchJsonWithTimeout(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`).catch(() => ({}));
  return {
    ip,
    ports: Array.isArray(data?.ports) ? data.ports : [],
    vulns: Array.isArray(data?.vulns) ? data.vulns : [],
    hostnames: Array.isArray(data?.hostnames) ? data.hostnames : []
  };
}

async function collectAiSsl(host) {
  const data = await fetchJsonWithTimeout(`https://api.ssllabs.com/api/v3/analyze?host=${encodeURIComponent(host)}&publish=off&all=done&fromCache=on`).catch(() => ({}));
  return {
    status: String(data?.status || "UNKNOWN"),
    endpoints: Array.isArray(data?.endpoints) ? data.endpoints.map((e) => ({
      ipAddress: String(e?.ipAddress || ""),
      grade: String(e?.grade || e?.statusMessage || "")
    })) : []
  };
}

async function collectAiThreat(host) {
  const normalized = normalizeHost(host);
  const ip = await resolveDomainToIp(normalized);
  const feeds = await loadThreatFeeds();
  const domainHits = feeds.phishingDomains.has(normalized) ? ["openphish-domain"] : [];
  const ipHits = ip ? [
    feeds.maliciousIps.has(ip) ? "ipsum-malicious-ip" : "",
    feeds.botnetIps.has(ip) ? "feodo-botnet-ip" : ""
  ].filter(Boolean) : [];
  const [domainUrlhaus, ipUrlhaus] = await Promise.all([
    lookupUrlhaus(normalized, "domain").catch(() => ({ hit: false, evidence: "unavailable" })),
    ip ? lookupUrlhaus(ip, "ip").catch(() => ({ hit: false, evidence: "unavailable" })) : Promise.resolve({ hit: false, evidence: "no ip" })
  ]);
  return {
    ip,
    domainHits,
    ipHits,
    urlhaus: {
      domain: domainUrlhaus,
      ip: ipUrlhaus
    }
  };
}

async function collectAiTech(host) {
  const url = /^https?:\/\//i.test(host) ? host : `https://${host}`;
  const html = (await fetchTextWithTimeout(url).catch(() => "")).toLowerCase();
  const hits = [];
  if (/wp-content|wordpress/.test(html)) hits.push("WordPress");
  if (/shopify/.test(html)) hits.push("Shopify");
  if (/wix-static|wix.com/.test(html)) hits.push("Wix");
  if (/__next|react/.test(html)) hits.push("React/Next.js");
  if (/angular/.test(html)) hits.push("Angular");
  if (/vue/.test(html)) hits.push("Vue");
  if (/cloudflare/.test(html)) hits.push("Cloudflare");
  if (/google-analytics|gtag\(/.test(html)) hits.push("Google Analytics");
  if (/bootstrap/.test(html)) hits.push("Bootstrap");
  return hits;
}

async function collectAiLeak(host) {
  const url = /^https?:\/\//i.test(host) ? host : `https://${host}`;
  const html = await fetchTextWithTimeout(url).catch(() => "");
  const emails = Array.from(new Set((html.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) || []).slice(0, 30)));
  const forms = (html.match(/<form\b/gi) || []).length;
  const secrets = [];
  if (/api[_-]?key/i.test(html)) secrets.push("api-key marker");
  if (/aws[_-]?secret/i.test(html)) secrets.push("aws-secret marker");
  if (/authorization/i.test(html)) secrets.push("authorization marker");
  return { emails, forms, secrets };
}

function buildAiRisk(results) {
  let score = 0;
  const subdomains = Array.isArray(results.subdomains) ? results.subdomains.length : 0;
  const ports = Array.isArray(results.ports?.ports) ? results.ports.ports.length : 0;
  const vulnCount = Array.isArray(results.ports?.vulns) ? results.ports.vulns.length : 0;
  const techCount = Array.isArray(results.tech) ? results.tech.length : 0;
  const emailCount = Array.isArray(results.leak?.emails) ? results.leak.emails.length : 0;
  const secretCount = Array.isArray(results.leak?.secrets) ? results.leak.secrets.length : 0;
  const threatCount = (results.threat?.domainHits?.length || 0) + (results.threat?.ipHits?.length || 0)
    + (results.threat?.urlhaus?.domain?.hit ? 1 : 0) + (results.threat?.urlhaus?.ip?.hit ? 1 : 0);
  if (subdomains >= 20) score += 18;
  else if (subdomains >= 5) score += 9;
  score += Math.min(24, ports * 3);
  score += Math.min(25, vulnCount * 6);
  score += Math.min(12, emailCount * 3);
  score += Math.min(10, secretCount * 5);
  score += Math.min(18, threatCount * 6);
  if (techCount >= 4) score += 6;
  const level = score >= 70 ? "CRITICAL" : score >= 50 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW";
  return { score: clampNumber(score, 0, 100), level };
}

function buildHeuristicAiSummary({ target, team, selections, results, risk }) {
  const lines = [];
  lines.push(`${team.toUpperCase()} assessment for ${target}`);
  if (results.subdomains) lines.push(`Subdomains discovered: ${results.subdomains.length}`);
  if (results.ports?.ports) lines.push(`Open ports: ${results.ports.ports.join(", ") || "none"}`);
  if (results.ssl?.status) lines.push(`SSL status: ${results.ssl.status}`);
  if (results.dns?.ns?.length) lines.push(`Name servers: ${results.dns.ns.slice(0, 4).join(", ")}`);
  if (results.tech?.length) lines.push(`Detected stack: ${results.tech.join(", ")}`);
  if (results.leak?.emails?.length) lines.push(`Public emails exposed in page source: ${results.leak.emails.length}`);
  if ((results.threat?.domainHits?.length || 0) + (results.threat?.ipHits?.length || 0) > 0) {
    lines.push(`Threat intel hits present on discovered assets.`);
  }
  lines.push(`Risk score: ${risk.level} (${risk.score}/100)`);
  if (team === "blue") lines.push("Focus next on patching exposure, reducing unnecessary services, and validating external attack surface.");
  if (team === "red") lines.push("Focus next on reconnaissance correlation and evidence-led mapping only within written authorization.");
  lines.push(`Selections executed: ${selections.join(", ")}`);
  return lines.join("\n");
}

async function runAdminAiWorkflow({ target, team, selections }) {
  const host = normalizeHost(target);
  if (!host || !isLikelyDomain(host)) {
    throw new Error("Enter a valid domain");
  }
  const normalizedSelections = [...new Set((Array.isArray(selections) ? selections : []).map((x) => String(x || "").trim().toLowerCase()).filter(Boolean))];
  const activeSelections = normalizedSelections.length ? normalizedSelections : ["dns", "whois", "ssl", "subdomains", "ports", "threat", "tech", "leak"];
  const results = {};
  if (activeSelections.includes("dns")) results.dns = await collectAiDns(host);
  if (activeSelections.includes("whois")) results.whois = await collectAiWhois(host);
  if (activeSelections.includes("ssl")) results.ssl = await collectAiSsl(host);
  if (activeSelections.includes("subdomains")) results.subdomains = await collectAiSubdomains(host);
  if (activeSelections.includes("ports")) results.ports = await collectAiPorts(host);
  if (activeSelections.includes("threat")) results.threat = await collectAiThreat(host);
  if (activeSelections.includes("tech")) results.tech = await collectAiTech(host);
  if (activeSelections.includes("leak")) results.leak = await collectAiLeak(host);
  const risk = buildAiRisk(results);
  const prompt = [
    `You are ${ADMIN_BOT_NAME}, an admin-only AI security analyst inside a modern security operations platform.`,
    `Current server time: ${new Date().toISOString()}`,
    `Target: ${host}`,
    `Team mode: ${team}`,
    `Selections: ${activeSelections.join(", ")}`,
    `Return structured markdown with: Executive Summary, Findings, Risk Score, Analyst Notes, and Next Actions.`,
    `Be specific and useful. If information is missing, say what is missing instead of refusing.`,
    `Keep it focused on authorized security assessment and defensive interpretation.`,
    `Structured results JSON:`,
    JSON.stringify({ target: host, team, selections: activeSelections, results, risk }, null, 2)
  ].join("\n\n");
  let analysis = buildHeuristicAiSummary({ target: host, team, selections: activeSelections, results, risk });
  if (geminiEnabled()) {
    analysis = await callGeminiText(prompt, `You are ${ADMIN_BOT_NAME}. Help an admin run blue-team and authorized red-team analysis over existing findings. Do not provide exploit steps. Give clear, detailed, high-value analysis with practical next actions.`);
  }
  return { target: host, team, selections: activeSelections, results, risk, analysis };
}

async function getAdminCounts() {
  const [users, logins, history] = await Promise.all([
    one("SELECT COUNT(*)::int c FROM users"),
    one("SELECT COUNT(*)::int c FROM login_logs"),
    one("SELECT COUNT(*)::int c FROM scan_history")
  ]);
  return {
    users: Number(users?.c || 0),
    logins: Number(logins?.c || 0),
    scans: Number(history?.c || 0)
  };
}

function parseAiRunCommand(message) {
  const m = String(message || "").trim().match(/^(scan|analyze|run)\s+([a-z0-9.-]+\.[a-z]{2,})(?:\s+(blue|red))?(?:\s+([a-z,\s-]+))?$/i);
  if (!m) return null;
  return {
    target: m[2],
    team: (m[3] || "blue").toLowerCase(),
    selections: String(m[4] || "").split(/[,\s]+/).map((x) => x.trim().toLowerCase()).filter(Boolean)
  };
}

async function handleAdminAiCommand(req, message) {
  const clean = String(message || "").trim();
  const lower = clean.toLowerCase();
  if (!clean) return { reply: "Enter a command or question.", mode: "empty" };

  const runCommand = parseAiRunCommand(clean);
  if (runCommand) {
    const workflow = await runAdminAiWorkflow(runCommand);
    adminAiState.set(req.user.id, workflow);
    return {
      reply: `${ADMIN_BOT_NAME} completed ${runCommand.team.toUpperCase()} workflow for ${workflow.target}. Risk: ${workflow.risk.level} (${workflow.risk.score}/100).`,
      mode: "workflow",
      workflow
    };
  }

  if (/(show|list).*(users|accounts)|how many (users|accounts)/.test(lower)) {
    const { rows } = await q("SELECT username,email,role,disabled FROM users ORDER BY username ASC LIMIT 200");
    const counts = await getAdminCounts();
    return {
      mode: "command",
      reply: `${ADMIN_BOT_NAME}: ${counts.users} accounts found.`,
      data: { users: rows, counts }
    };
  }

  if (/show history|recent history|scan history/.test(lower)) {
    const { rows } = await q(`
      SELECT u.username, h.time, h.type, h.target, h.status
      FROM scan_history h JOIN users u ON u.id=h.user_id
      ORDER BY h.id DESC LIMIT 40
    `);
    return { mode: "command", reply: `${ADMIN_BOT_NAME}: recent history loaded (${rows.length} rows).`, data: { history: rows } };
  }

  if (/db stats|database stats|overview/.test(lower)) {
    const counts = await getAdminCounts();
    return { mode: "command", reply: `${ADMIN_BOT_NAME}: users=${counts.users}, logins=${counts.logins}, scans=${counts.scans}.`, data: { counts } };
  }

  let m = lower.match(/^show user\s+([a-z0-9_.-]{3,24})$/i);
  if (m) {
    const row = await one("SELECT username,email,role,disabled,created_at FROM users WHERE username=$1", [m[1]]);
    if (!row) return { mode: "command", reply: `${ADMIN_BOT_NAME}: user not found.` };
    return { mode: "command", reply: `${ADMIN_BOT_NAME}: user ${row.username} loaded.`, data: { user: row } };
  }

  m = lower.match(/^delete user\s+([a-z0-9_.-]{3,24})$/i);
  if (m) {
    const username = m[1];
    if (username === ADMIN_USER) return { mode: "command", reply: `${ADMIN_BOT_NAME}: core admin cannot be deleted.` };
    const row = await one("SELECT id FROM users WHERE username=$1", [username]);
    if (!row) return { mode: "command", reply: `${ADMIN_BOT_NAME}: user not found.` };
    await q("DELETE FROM users WHERE id=$1", [row.id]);
    return { mode: "command", reply: `${ADMIN_BOT_NAME}: deleted user ${username}.` };
  }

  m = lower.match(/^(disable|enable) user\s+([a-z0-9_.-]{3,24})$/i);
  if (m) {
    const disable = m[1] === "disable";
    const username = m[2];
    if (username === ADMIN_USER && disable) return { mode: "command", reply: `${ADMIN_BOT_NAME}: core admin cannot be disabled.` };
    const row = await one("SELECT id FROM users WHERE username=$1", [username]);
    if (!row) return { mode: "command", reply: `${ADMIN_BOT_NAME}: user not found.` };
    await q("UPDATE users SET disabled=$1, updated_at=$2 WHERE id=$3", [disable ? 1 : 0, new Date().toISOString(), row.id]);
    return { mode: "command", reply: `${ADMIN_BOT_NAME}: ${disable ? "disabled" : "enabled"} user ${username}.` };
  }

  return null;
}

function clampNumber(v, min, max) {
  return Math.max(min, Math.min(max, v));
}

function parseFeedLines(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter((x) => x && !x.startsWith("#") && !x.startsWith(";") && !x.startsWith("//"));
}

function isIPv4(input) {
  const v = String(input || "").trim();
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return false;
  return v.split(".").every((x) => Number(x) >= 0 && Number(x) <= 255);
}

function isLikelyDomain(input) {
  const v = String(input || "").trim().toLowerCase();
  return /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(v);
}

function normalizeHost(input) {
  const raw = String(input || "").trim();
  if (!raw) return "";
  try {
    return new URL(raw.startsWith("http") ? raw : `http://${raw}`).hostname.toLowerCase();
  } catch {
    return raw.replace(/^https?:\/\//i, "").split("/")[0].toLowerCase();
  }
}

function normalizeIp(input) {
  return String(input || "")
    .split(",")[0]
    .trim()
    .replace(/^::ffff:/, "");
}

function isPrivateIp(ip) {
  const value = normalizeIp(ip);
  if (!value) return true;
  if (value === "::1" || value === "127.0.0.1") return true;
  if (/^10\./.test(value)) return true;
  if (/^192\.168\./.test(value)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(value)) return true;
  if (/^169\.254\./.test(value)) return true;
  return false;
}

function detectIndicatorType(indicator) {
  const value = String(indicator || "").trim();
  if (!value) return "unknown";
  if (isIPv4(value)) return "ip";
  if (/^https?:\/\//i.test(value)) return "url";
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(value)) return "hash";
  const host = normalizeHost(value);
  if (isLikelyDomain(host)) return "domain";
  return "unknown";
}

async function fetchTextWithTimeout(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), INTEL_HTTP_TIMEOUT_MS);
  try {
    const res = await fetch(url, { signal: controller.signal, headers: { "User-Agent": "osint-redteam-backend/1.0" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonWithTimeout(url, init = undefined) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), INTEL_HTTP_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      ...(init || {}),
      signal: controller.signal,
      headers: { "User-Agent": "osint-redteam-backend/1.0", ...(init?.headers || {}) }
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function loadThreatFeeds() {
  if (Date.now() - intelFeedCache.loadedAt < INTEL_FEED_TTL_MS && intelFeedCache.maliciousIps.size > 0) {
    return intelFeedCache;
  }

  let maliciousIps = new Set();
  let botnetIps = new Set();
  let phishingDomains = new Set();

  const [ipsumText, botnetText, openphishText] = await Promise.all([
    fetchTextWithTimeout("https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt").catch(() => ""),
    fetchTextWithTimeout("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt").catch(() => ""),
    fetchTextWithTimeout("https://openphish.com/feed.txt").catch(() => "")
  ]);

  parseFeedLines(ipsumText).forEach((line) => {
    const ip = line.split(/\s+/)[0];
    if (isIPv4(ip)) maliciousIps.add(ip);
  });

  parseFeedLines(botnetText).forEach((ip) => {
    if (isIPv4(ip)) botnetIps.add(ip);
  });

  parseFeedLines(openphishText).forEach((rawUrl) => {
    const h = normalizeHost(rawUrl);
    if (isLikelyDomain(h)) phishingDomains.add(h);
  });

  intelFeedCache.loadedAt = Date.now();
  intelFeedCache.maliciousIps = maliciousIps;
  intelFeedCache.botnetIps = botnetIps;
  intelFeedCache.phishingDomains = phishingDomains;
  intelFeedCache.sourceStats = {
    maliciousIps: maliciousIps.size,
    botnetIps: botnetIps.size,
    phishingDomains: phishingDomains.size
  };

  return intelFeedCache;
}

async function lookupThreatFox(indicator) {
  const payload = { query: "search_ioc", search_term: indicator };
  const data = await fetchJsonWithTimeout("https://threatfox-api.abuse.ch/api/v1/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

  const rows = Array.isArray(data?.data) ? data.data : [];
  if (!rows.length) return { hit: false, evidence: "no entries" };
  const top = rows[0];
  return {
    hit: true,
    evidence: `${rows.length} entries (first malware=${top?.malware || "unknown"})`
  };
}

async function lookupUrlhaus(indicator, type) {
  if (type !== "ip" && type !== "domain" && type !== "url") {
    return { hit: false, evidence: "not supported for this type" };
  }

  if (type === "url") {
    const body = new URLSearchParams();
    body.set("url", indicator);
    const data = await fetchJsonWithTimeout("https://urlhaus-api.abuse.ch/v1/url/", {
      method: "POST",
      body
    });
    if (String(data?.query_status || "").toLowerCase() !== "ok") {
      return { hit: false, evidence: `status=${data?.query_status || "none"}` };
    }
    return {
      hit: true,
      evidence: `status=${data?.url_status || "unknown"}, threat=${data?.threat || "unknown"}`
    };
  }

  const body = new URLSearchParams();
  body.set("host", indicator);
  const data = await fetchJsonWithTimeout("https://urlhaus-api.abuse.ch/v1/host/", {
    method: "POST",
    body
  });
  const hasPayloads = Array.isArray(data?.urls) && data.urls.length > 0;
  return {
    hit: hasPayloads,
    evidence: hasPayloads ? `${data.urls.length} malicious URLs mapped` : `status=${data?.query_status || "none"}`
  };
}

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
      auth_provider TEXT,
      auth_provider_id TEXT,
      password_set INTEGER NOT NULL DEFAULT 1,
      role TEXT NOT NULL DEFAULT 'user',
      disabled INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL
    );
  `);
  await q("ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider TEXT;");
  await q("ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_provider_id TEXT;");
  await q("ALTER TABLE users ADD COLUMN IF NOT EXISTS password_set INTEGER NOT NULL DEFAULT 1;");
  await q("CREATE UNIQUE INDEX IF NOT EXISTS users_auth_provider_idx ON users(auth_provider, auth_provider_id);");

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
      detail TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await q("ALTER TABLE scan_history ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()");

  await q(`
    CREATE TABLE IF NOT EXISTS intel_feedback (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      indicator TEXT NOT NULL,
      indicator_type TEXT NOT NULL,
      verdict TEXT NOT NULL,
      notes TEXT,
      created_at TIMESTAMPTZ NOT NULL
    );
  `);

  await q("CREATE INDEX IF NOT EXISTS idx_intel_feedback_indicator ON intel_feedback(indicator)");
  await q("CREATE INDEX IF NOT EXISTS idx_intel_feedback_user ON intel_feedback(user_id)");

  const now = new Date().toISOString();
  const existing = await one("SELECT id FROM users WHERE username=$1", [ADMIN_USER]);
  if (!existing) {
    const passHash = bcrypt.hashSync(ADMIN_PASS, BCRYPT_ROUNDS);
    await q(
      `INSERT INTO users(username,email,pass_hash,password_set,role,disabled,created_at,updated_at)
       VALUES($1,$2,$3,1,'admin',0,$4,$4)`,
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

function oauthEnabled(provider) {
  if (provider === "google") return !!(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET);
  if (provider === "github") return !!(GITHUB_CLIENT_ID && GITHUB_CLIENT_SECRET);
  return false;
}

function oauthRedirectUri(provider) {
  return `${BACKEND_PUBLIC_URL}/api/oauth/${provider}/callback`;
}

function createOAuthState(provider) {
  const value = crypto.randomBytes(24).toString("hex");
  oauthStates.set(value, { provider, exp: Date.now() + 10 * 60 * 1000 });
  return value;
}

function consumeOAuthState(provider, state) {
  const info = oauthStates.get(state);
  if (!info) return false;
  oauthStates.delete(state);
  return info.provider === provider && info.exp > Date.now();
}

function oauthFailureRedirect(message) {
  return `${FRONTEND_PUBLIC_URL}/index.html?oauth_error=${encodeURIComponent(message)}`;
}

function oauthSuccessRedirect(token) {
  return `${FRONTEND_PUBLIC_URL}/index.html?oauth=1&token=${encodeURIComponent(token)}`;
}

async function ensureUniqueUsername(baseName) {
  let base = String(baseName || "user").toLowerCase().replace(/[^a-z0-9_.-]/g, "");
  if (!base) base = "user";
  if (base.length < 3) base = `${base}user`;
  base = base.slice(0, 20);
  let candidate = base;
  let tries = 0;
  while (tries < 50) {
    const exists = await one("SELECT id FROM users WHERE username=$1", [candidate]);
    if (!exists) return candidate;
    tries += 1;
    candidate = `${base.slice(0, Math.max(3, 20 - String(tries).length))}${tries}`;
  }
  return `${base.slice(0, 12)}${Date.now().toString().slice(-6)}`;
}

async function upsertOAuthUser({ provider, providerId, email, displayName }) {
  const now = new Date().toISOString();
  const safeEmail = String(email || "").trim().toLowerCase();
  if (!safeEmail) throw new Error("oauth email missing");
  let user = await one(
    "SELECT id,username,email,role,disabled,password_set FROM users WHERE auth_provider=$1 AND auth_provider_id=$2",
    [provider, String(providerId)]
  );
  if (user) return { user, created: false };

  user = await one(
    "SELECT id,username,email,role,disabled,password_set FROM users WHERE lower(email)=$1",
    [safeEmail]
  );
  if (user) {
    await q(
      "UPDATE users SET auth_provider=$1, auth_provider_id=$2, updated_at=$3 WHERE id=$4",
      [provider, String(providerId), now, user.id]
    );
    return { user, created: false };
  }

  const username = await ensureUniqueUsername(displayName || safeEmail.split("@")[0] || provider);
  const passHash = bcrypt.hashSync(crypto.randomBytes(32).toString("hex"), BCRYPT_ROUNDS);
  const inserted = await one(
    `INSERT INTO users(username,email,pass_hash,auth_provider,auth_provider_id,password_set,role,disabled,created_at,updated_at)
     VALUES($1,$2,$3,$4,$5,0,'user',0,$6,$6)
     RETURNING id,username,email,role,disabled,password_set`,
    [username, safeEmail, passHash, provider, String(providerId), now]
  );
  return { user: inserted, created: true };
}

async function fetchGoogleProfile(code) {
  const tokenBody = new URLSearchParams({
    code,
    client_id: GOOGLE_CLIENT_ID,
    client_secret: GOOGLE_CLIENT_SECRET,
    redirect_uri: oauthRedirectUri("google"),
    grant_type: "authorization_code"
  });
  const tokenData = await fetchJsonWithTimeout("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: tokenBody.toString()
  });
  const profile = await fetchJsonWithTimeout("https://openidconnect.googleapis.com/v1/userinfo", {
    headers: { Authorization: `Bearer ${tokenData.access_token}` }
  });
  return {
    providerId: profile.sub,
    email: profile.email,
    displayName: profile.name || profile.given_name || (profile.email || "").split("@")[0]
  };
}

async function fetchGithubProfile(code) {
  const tokenBody = new URLSearchParams({
    client_id: GITHUB_CLIENT_ID,
    client_secret: GITHUB_CLIENT_SECRET,
    code,
    redirect_uri: oauthRedirectUri("github")
  });
  const tokenData = await fetchJsonWithTimeout("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json"
    },
    body: tokenBody.toString()
  });
  const profile = await fetchJsonWithTimeout("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${tokenData.access_token}`,
      Accept: "application/vnd.github+json"
    }
  });
  let email = profile.email || "";
  if (!email) {
    const emails = await fetchJsonWithTimeout("https://api.github.com/user/emails", {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
        Accept: "application/vnd.github+json"
      }
    }).catch(() => []);
    const primary = Array.isArray(emails) ? (emails.find((x) => x.primary && x.verified) || emails.find((x) => x.verified) || emails[0]) : null;
    email = primary?.email || "";
  }
  return {
    providerId: profile.id,
    email,
    displayName: profile.login || profile.name || (email || "").split("@")[0]
  };
}

setInterval(() => {
  const now = Date.now();
  for (const [state, info] of oauthStates.entries()) {
    if (!info || info.exp <= now) oauthStates.delete(state);
  }
}, 30_000);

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
      "SELECT id,username,email,role,disabled,auth_provider,password_set FROM users WHERE id=$1",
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
const corsOptions = {
  origin(origin, cb) {
    if (!origin) return cb(null, true);
    if (ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
    if (isTrustedPreviewOrigin(origin)) return cb(null, true);
    if (!IS_PROD && isLocalDevOrigin(origin)) return cb(null, true);
    return cb(new Error("CORS blocked"));
  },
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  credentials: true
};
app.use(cors(corsOptions));
app.options("*", cors(corsOptions));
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
app.use("/api/oauth", authLimiter);
app.use("/api/admin", adminLimiter);

app.get("/api/health", asyncWrap(async (_req, res) => {
  await q("SELECT 1");
  res.json({ ok: true, dbType: "postgres" });
}));

app.get("/api/oauth/providers", (_req, res) => {
  res.json({
    ok: true,
    providers: {
      google: oauthEnabled("google"),
      github: oauthEnabled("github")
    }
  });
});

app.get("/api/oauth/:provider/start", (req, res) => {
  const provider = String(req.params.provider || "").toLowerCase();
  if (!oauthEnabled(provider)) return res.redirect(oauthFailureRedirect(`${provider} login is not configured`));
  const state = createOAuthState(provider);

  if (provider === "google") {
    const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    url.searchParams.set("client_id", GOOGLE_CLIENT_ID);
    url.searchParams.set("redirect_uri", oauthRedirectUri("google"));
    url.searchParams.set("response_type", "code");
    url.searchParams.set("scope", "openid email profile");
    url.searchParams.set("prompt", "select_account");
    url.searchParams.set("state", state);
    return res.redirect(url.toString());
  }

  if (provider === "github") {
    const url = new URL("https://github.com/login/oauth/authorize");
    url.searchParams.set("client_id", GITHUB_CLIENT_ID);
    url.searchParams.set("redirect_uri", oauthRedirectUri("github"));
    url.searchParams.set("scope", "read:user user:email");
    url.searchParams.set("state", state);
    return res.redirect(url.toString());
  }

  return res.redirect(oauthFailureRedirect("unsupported oauth provider"));
});

app.get("/api/oauth/:provider/callback", asyncWrap(async (req, res) => {
  const provider = String(req.params.provider || "").toLowerCase();
  const code = String(req.query.code || "");
  const state = String(req.query.state || "");
  const oauthError = String(req.query.error || "");

  if (oauthError) return res.redirect(oauthFailureRedirect(`${provider} oauth error: ${oauthError}`));
  if (!oauthEnabled(provider)) return res.redirect(oauthFailureRedirect(`${provider} login is not configured`));
  if (!code || !state || !consumeOAuthState(provider, state)) {
    return res.redirect(oauthFailureRedirect("oauth state validation failed"));
  }

  let profile;
  try {
    profile = provider === "google" ? await fetchGoogleProfile(code) : await fetchGithubProfile(code);
  } catch {
    return res.redirect(oauthFailureRedirect(`${provider} profile fetch failed`));
  }

  if (!profile?.email) {
    return res.redirect(oauthFailureRedirect(`${provider} account email is required`));
  }

  const oauthResult = await upsertOAuthUser({
    provider,
    providerId: profile.providerId,
    email: profile.email,
    displayName: profile.displayName
  });
  const user = oauthResult.user;

  if (!user || Number(user.disabled) === 1) {
    return res.redirect(oauthFailureRedirect("account unavailable"));
  }

  if (oauthResult.created) {
    sendWelcomeEmail({ email: user.email, username: user.username, provider }).catch((err) => {
      console.warn("[MAIL] welcome email failed:", err.message);
    });
  }

  const token = signToken(user);
  const teamRow = await one("SELECT team_mode FROM user_settings WHERE user_id=$1", [user.id]);
  const team = teamRow?.team_mode || "blue";
  await q(
    `INSERT INTO user_settings(user_id,team_mode,updated_at)
     VALUES($1,$2,$3)
     ON CONFLICT(user_id)
     DO UPDATE SET updated_at=EXCLUDED.updated_at`,
    [user.id, team, new Date().toISOString()]
  );
  await q(
    `INSERT INTO login_logs(username,login_time,ip,user_agent,ok)
     VALUES($1,$2,$3,$4,$5)`,
    [user.username, new Date().toISOString(), String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || ""), String(req.headers["user-agent"] || ""), 1]
  );
  sendLoginAlertEmail({
    email: user.email,
    username: user.username,
    ip: String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || ""),
    userAgent: String(req.headers["user-agent"] || ""),
    provider
  }).catch((err) => {
    console.warn("[MAIL] login alert failed:", err.message);
  });

  return res.redirect(oauthSuccessRedirect(token));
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
    `INSERT INTO users(username,email,pass_hash,password_set,role,disabled,created_at,updated_at)
     VALUES($1,$2,$3,1,'user',0,$4,$4)`,
    [username, email, passHash, now]
  );
  sendWelcomeEmail({ email, username, provider: "email" }).catch((err) => {
    console.warn("[MAIL] welcome email failed:", err.message);
  });
  res.json({ ok: true });
}));

app.post("/api/login", asyncWrap(async (req, res) => {
  const login = String(req.body.login || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "");
  const userAgent = String(req.headers["user-agent"] || "");
  const user = await one(
    `SELECT id,username,email,role,disabled,pass_hash,auth_provider,password_set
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
  sendLoginAlertEmail({
    email: user.email,
    username: user.username,
    ip,
    userAgent,
    provider: user.auth_provider || "email"
  }).catch((err) => {
    console.warn("[MAIL] login alert failed:", err.message);
  });
  res.json({
    ok: true,
    token,
    user: {
      username: user.username,
      email: user.email,
      role: user.role,
      auth_provider: user.auth_provider || "",
      password_set: Number(user.password_set) === 1 ? 1 : 0
    },
    team
  });
}));

app.get("/api/me", authRequired, asyncWrap(async (req, res) => {
  const teamRow = await one("SELECT team_mode FROM user_settings WHERE user_id=$1", [req.user.id]);
  const team = teamRow?.team_mode || "blue";
  res.json({ ok: true, user: req.user, team });
}));

app.post("/api/account/set-password", authRequired, asyncWrap(async (req, res) => {
  const password = String(req.body.password || "");
  const confirmPassword = String(req.body.confirmPassword || "");
  if (password.length < 8) return res.status(400).json({ error: "password too short (min 8)" });
  if (password !== confirmPassword) return res.status(400).json({ error: "passwords do not match" });
  const passHash = bcrypt.hashSync(password, BCRYPT_ROUNDS);
  await q(
    "UPDATE users SET pass_hash=$1, password_set=1, updated_at=$2 WHERE id=$3",
    [passHash, new Date().toISOString(), req.user.id]
  );
  res.json({ ok: true, message: "local password saved" });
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
    `SELECT time,type,target,status,detail,created_at
     FROM scan_history
     WHERE user_id=$1
     ORDER BY id DESC
     LIMIT 300`,
    [req.user.id]
  );
  res.json({ ok: true, items: rows });
}));

app.get("/api/dashboard/stats", authRequired, asyncWrap(async (req, res) => {
  const counts = await one(
    `SELECT
       COUNT(*)::int AS total,
       COUNT(*) FILTER (WHERE status='OK')::int AS ok,
       COUNT(*) FILTER (WHERE status='WARN')::int AS warn,
       COUNT(*) FILTER (WHERE status='FAIL')::int AS fail
     FROM scan_history
     WHERE user_id=$1`,
    [req.user.id]
  );
  const { rows: recent } = await q(
    `SELECT time,type,target,status,detail,created_at
     FROM scan_history
     WHERE user_id=$1
     ORDER BY id DESC
     LIMIT 12`,
    [req.user.id]
  );
  res.json({
    ok: true,
    counts: {
      total: Number(counts?.total || 0),
      ok: Number(counts?.ok || 0),
      warn: Number(counts?.warn || 0),
      fail: Number(counts?.fail || 0)
    },
    recent
  });
}));

app.post("/api/history", authRequired, asyncWrap(async (req, res) => {
  const time = String(req.body.time || new Date().toLocaleString());
  const type = String(req.body.type || "").slice(0, 60);
  const target = String(req.body.target || "").slice(0, 200);
  const status = String(req.body.status || "").slice(0, 20);
  const detail = String(req.body.detail || "").slice(0, 1000);
  const createdAt = new Date().toISOString();
  if (!type || !target || !status) return res.status(400).json({ error: "invalid history payload" });

  await q(
    `INSERT INTO scan_history(user_id,time,type,target,status,detail,created_at)
     VALUES($1,$2,$3,$4,$5,$6,$7)`,
    [req.user.id, time, type, target, status, detail, createdAt]
  );
  res.json({ ok: true });
}));

app.delete("/api/history", authRequired, asyncWrap(async (req, res) => {
  await q("DELETE FROM scan_history WHERE user_id=$1", [req.user.id]);
  res.json({ ok: true });
}));

app.get("/api/intel/ioc", authRequired, asyncWrap(async (req, res) => {
  const indicator = String(req.query.indicator || "").trim();
  if (!indicator || indicator.length > 2048) {
    return res.status(400).json({ error: "invalid indicator" });
  }

  const type = detectIndicatorType(indicator);
  const normalized = type === "domain" ? normalizeHost(indicator) : indicator;
  const feeds = await loadThreatFeeds();
  const sources = [];

  if (type === "ip") {
    sources.push({
      name: "ipsum-malicious-ip",
      weight: 30,
      hit: feeds.maliciousIps.has(normalized),
      evidence: feeds.maliciousIps.has(normalized) ? "listed in IPSUM level 3" : "not listed"
    });
    sources.push({
      name: "feodo-botnet-ip",
      weight: 30,
      hit: feeds.botnetIps.has(normalized),
      evidence: feeds.botnetIps.has(normalized) ? "listed in Feodo botnet tracker" : "not listed"
    });
  }

  if (type === "domain") {
    const hit = feeds.phishingDomains.has(normalized);
    sources.push({
      name: "openphish-domain",
      weight: 28,
      hit,
      evidence: hit ? "domain seen in OpenPhish feed" : "not listed"
    });
  }

  const [threatFox, urlhaus] = await Promise.all([
    lookupThreatFox(normalized).catch((e) => ({ hit: false, evidence: `lookup failed: ${e.message}` })),
    lookupUrlhaus(normalized, type).catch((e) => ({ hit: false, evidence: `lookup failed: ${e.message}` }))
  ]);

  sources.push({ name: "threatfox", weight: 25, hit: !!threatFox.hit, evidence: threatFox.evidence || "n/a" });
  sources.push({ name: "urlhaus", weight: 25, hit: !!urlhaus.hit, evidence: urlhaus.evidence || "n/a" });

  const totalWeight = sources.reduce((sum, s) => sum + s.weight, 0) || 1;
  const hitWeight = sources.filter((s) => s.hit).reduce((sum, s) => sum + s.weight, 0);

  const feedbackRow = await one(
    `SELECT
      COUNT(*) FILTER (WHERE verdict='true_positive')::int AS tp,
      COUNT(*) FILTER (WHERE verdict='false_positive')::int AS fp,
      COUNT(*) FILTER (WHERE verdict='unknown')::int AS unk
     FROM intel_feedback
     WHERE indicator=$1`,
    [normalized.toLowerCase()]
  );

  const tp = Number(feedbackRow?.tp || 0);
  const fp = Number(feedbackRow?.fp || 0);
  const unk = Number(feedbackRow?.unk || 0);
  let adjustment = 0;
  if (tp + fp >= 3 && tp > fp) adjustment = Math.min(15, (tp - fp) * 3);
  if (tp + fp >= 3 && fp > tp) adjustment = -Math.min(20, (fp - tp) * 4);
  if (unk >= 5) adjustment = Math.max(adjustment - 5, -25);

  const confidence = clampNumber(Math.round((hitWeight / totalWeight) * 100) + adjustment, 0, 100);
  const maliciousSources = sources.filter((s) => s.hit).length;

  res.json({
    ok: true,
    indicator: normalized,
    type,
    confidence,
    maliciousSources,
    totalSources: sources.length,
    feedback: { true_positive: tp, false_positive: fp, unknown: unk, adjustment },
    feedStats: feeds.sourceStats,
    sources
  });
}));

app.get("/api/intel/passive-dns", authRequired, asyncWrap(async (req, res) => {
  const raw = String(req.query.domain || "").trim();
  const domain = normalizeHost(raw);
  if (!domain || !isLikelyDomain(domain)) {
    return res.status(400).json({ error: "invalid domain" });
  }

  const [aResp, aaaaResp, nsResp, mxResp, txtResp, certResp] = await Promise.all([
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`).catch(() => ({})),
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=AAAA`).catch(() => ({})),
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=NS`).catch(() => ({})),
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=MX`).catch(() => ({})),
    fetchJsonWithTimeout(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=TXT`).catch(() => ({})),
    fetchJsonWithTimeout(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`).catch(() => [])
  ]);

  const aRecords = Array.isArray(aResp?.Answer) ? aResp.Answer.map((x) => String(x.data || "").trim()).filter(isIPv4) : [];
  const aaaaRecords = Array.isArray(aaaaResp?.Answer) ? aaaaResp.Answer.map((x) => String(x.data || "").trim()).filter(Boolean) : [];
  const nsRecords = Array.isArray(nsResp?.Answer) ? nsResp.Answer.map((x) => String(x.data || "").trim().replace(/\.$/, "")).filter(Boolean) : [];
  const mxRecords = Array.isArray(mxResp?.Answer) ? mxResp.Answer.map((x) => String(x.data || "").trim()).filter(Boolean) : [];
  const txtRecords = Array.isArray(txtResp?.Answer) ? txtResp.Answer.map((x) => String(x.data || "").trim()).filter(Boolean) : [];

  const certNames = new Set();
  const certRows = Array.isArray(certResp) ? certResp.slice(0, 250) : [];
  certRows.forEach((row) => {
    const value = String(row?.name_value || "");
    value.split(/\n+/).forEach((entry) => {
      const cleaned = entry.replace(/^\*\./, "").trim().toLowerCase();
      if (cleaned && cleaned.endsWith(domain)) certNames.add(cleaned);
    });
  });

  const ipIntel = [];
  for (const ip of [...new Set(aRecords)].slice(0, 6)) {
    const info = await fetchJsonWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`).catch(() => ({}));
    if (info?.success === false) continue;
    ipIntel.push({
      ip,
      asn: String(info?.connection?.asn || ""),
      isp: String(info?.connection?.isp || ""),
      country: String(info?.country || "")
    });
  }

  const uniqueAsn = [...new Set(ipIntel.map((x) => x.asn).filter(Boolean))];
  const uniqueIsps = [...new Set(ipIntel.map((x) => x.isp).filter(Boolean))];

  res.json({
    ok: true,
    domain,
    records: {
      a: [...new Set(aRecords)],
      aaaa: [...new Set(aaaaRecords)],
      ns: [...new Set(nsRecords)],
      mx: [...new Set(mxRecords)],
      txt: [...new Set(txtRecords)]
    },
    certificateSubdomains: [...certNames].slice(0, 200),
    ipIntel,
    correlation: {
      uniqueIps: [...new Set(aRecords)].length,
      uniqueAsn: uniqueAsn.length,
      uniqueProviders: uniqueIsps.length,
      certSubdomainCount: certNames.size
    }
  });
}));

app.post("/api/intel/feedback", authRequired, asyncWrap(async (req, res) => {
  const indicatorRaw = String(req.body.indicator || "").trim();
  const indicator = indicatorRaw.toLowerCase();
  const indicatorType = String(req.body.indicator_type || detectIndicatorType(indicator)).toLowerCase();
  const verdict = String(req.body.verdict || "").trim().toLowerCase();
  const notes = String(req.body.notes || "").trim().slice(0, 800);

  if (!indicator || indicator.length > 2048) return res.status(400).json({ error: "invalid indicator" });
  if (!["true_positive", "false_positive", "unknown"].includes(verdict)) {
    return res.status(400).json({ error: "invalid verdict" });
  }

  await q(
    `INSERT INTO intel_feedback(user_id,indicator,indicator_type,verdict,notes,created_at)
     VALUES($1,$2,$3,$4,$5,$6)`,
    [req.user.id, indicator, indicatorType, verdict, notes, new Date().toISOString()]
  );

  res.json({ ok: true });
}));

app.get("/api/intel/feedback-summary", authRequired, asyncWrap(async (req, res) => {
  const indicator = String(req.query.indicator || "").trim().toLowerCase();
  const params = [];
  const where = [];
  if (indicator) {
    params.push(indicator);
    where.push(`indicator=$${params.length}`);
  }
  const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

  const summary = await one(
    `SELECT
      COUNT(*) FILTER (WHERE verdict='true_positive')::int AS tp,
      COUNT(*) FILTER (WHERE verdict='false_positive')::int AS fp,
      COUNT(*) FILTER (WHERE verdict='unknown')::int AS unk,
      COUNT(*)::int AS total
     FROM intel_feedback
     ${whereSql}`,
    params
  );

  const recentRows = (await q(
    `SELECT indicator, verdict, created_at, user_id
     FROM intel_feedback
     ${whereSql}
     ORDER BY id DESC
     LIMIT 10`,
    params
  )).rows;

  const tp = Number(summary?.tp || 0);
  const fp = Number(summary?.fp || 0);
  const unk = Number(summary?.unk || 0);
  const total = Number(summary?.total || 0);
  const precision = tp + fp > 0 ? Math.round((tp / (tp + fp)) * 100) : null;

  res.json({
    ok: true,
    indicator: indicator || null,
    counts: { true_positive: tp, false_positive: fp, unknown: unk, total },
    precision,
    recent: recentRows
  });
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
  dbViewTickets.set(ticket, { uid: req.user.id, exp: Date.now() + 10 * 60_000 });
  res.json({ ok: true, url: `/api/admin/db-view?ticket=${ticket}` });
});

app.get("/api/admin/db-view", asyncWrap(async (req, res) => {
  const ticket = String(req.query.ticket || "");
  const selectedQueryUser = String(req.query.user || "").trim();
  const info = dbViewTickets.get(ticket);
  if (!info || info.exp <= Date.now()) return res.status(403).send("Forbidden");

  const user = await one(
    "SELECT id,username,email,role,disabled FROM users WHERE id=$1",
    [info.uid]
  );
  if (!user || Number(user.disabled) === 1 || user.username !== ADMIN_USER || user.role !== "admin") {
    return res.status(403).send("Forbidden");
  }

  const users = (await q(`
    SELECT
      u.id,
      u.username,
      u.email,
      u.role,
      u.disabled,
      u.created_at,
      MAX(l.login_time) AS last_login
    FROM users u
    LEFT JOIN login_logs l ON l.username=u.username
    GROUP BY u.id, u.username, u.email, u.role, u.disabled, u.created_at
    ORDER BY COALESCE(MAX(l.login_time), u.created_at) DESC, u.username ASC
  `)).rows;

  const loginEvents = (await q(`
    SELECT username, login_time, ip, ok
    FROM login_logs
    ORDER BY id DESC
    LIMIT 3000
  `)).rows;

  const actionEvents = (await q(`
    SELECT
      u.username,
      h.time,
      h.type,
      h.target,
      h.status,
      h.detail,
      h.created_at
    FROM scan_history h
    JOIN users u ON u.id=h.user_id
    ORDER BY h.id DESC
    LIMIT 5000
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

  function formatViewTime(value) {
    if (!value) return "never";
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return String(value);
    return d.toLocaleString();
  }

  const initialUser = users.find((u) => u.username === selectedQueryUser) || users[0] || null;
  const initialUserLogins = initialUser
    ? loginEvents
      .filter((e) => e.username === initialUser.username)
      .sort((a, b) => new Date(b.login_time).getTime() - new Date(a.login_time).getTime())
      .slice(0, 200)
    : [];

  const initialLastLoginTime = initialUser?.last_login ? new Date(initialUser.last_login).getTime() : null;
  const initialSessionActions = initialUser
    ? actionEvents
      .filter((e) => e.username === initialUser.username)
      .filter((e) => {
        if (!initialLastLoginTime || Number.isNaN(initialLastLoginTime)) return true;
        const actionTime = new Date(e.created_at || e.time).getTime();
        if (Number.isNaN(actionTime)) return true;
        return actionTime >= initialLastLoginTime;
      })
      .sort((a, b) => new Date(b.created_at || b.time).getTime() - new Date(a.created_at || a.time).getTime())
      .slice(0, 500)
    : [];

  const usersTableRowsHtml = users.length
    ? users.map((u) => {
      const roleHtml = u.role === "admin" ? '<span class="pill">ADMIN</span>' : '<span class="pill">USER</span>';
      const activeClass = initialUser && initialUser.username === u.username ? "active" : "";
      const userHref = `/api/admin/db-view?ticket=${ticket}&user=${encodeURIComponent(u.username)}`;
      return `<tr class="userRow ${activeClass}" data-user="${esc(u.username)}">`
        + `<td><a class="userLink" href="${esc(userHref)}">${esc(u.username)}${Number(u.disabled) === 1 ? ' <span class="bad">(disabled)</span>' : ""}</a></td>`
        + `<td><a class="userLink" href="${esc(userHref)}">${roleHtml}</a></td>`
        + `<td><a class="userLink" href="${esc(userHref)}">${esc(formatViewTime(u.last_login))}</a></td>`
        + `</tr>`;
    }).join("")
    : '<tr><td colspan="3" class="warn">No users found in database view</td></tr>';

  const initialMetaHtml = initialUser
    ? `Email: <b>${esc(initialUser.email)}</b> | Role: <b>${esc(initialUser.role)}</b> | Last Login: <b>${esc(formatViewTime(initialUser.last_login))}</b> | Session Actions: <b>${initialSessionActions.length}</b>`
    : "No user selected.";

  const initialLoginRowsHtml = initialUserLogins.length
    ? initialUserLogins.map((l) => `<tr>`
      + `<td>${esc(formatViewTime(l.login_time))}</td>`
      + `<td>${esc(l.ip || "n/a")}</td>`
      + `<td class="${Number(l.ok) === 1 ? "good" : "bad"}">${Number(l.ok) === 1 ? "success" : "failed"}</td>`
      + `</tr>`).join("")
    : '<tr><td colspan="3" class="warn">No login records</td></tr>';

  const initialActionRowsHtml = initialSessionActions.length
    ? initialSessionActions.map((a) => {
      const status = String(a.status || "").toUpperCase();
      const statusClass = status === "OK" ? "good" : (status === "WARN" ? "warn" : "bad");
      return `<tr>`
        + `<td>${esc(formatViewTime(a.created_at || a.time))}</td>`
        + `<td>${esc(a.type || "")}</td>`
        + `<td>${esc(a.target || "")}</td>`
        + `<td class="${statusClass}">${esc(status || "N/A")}</td>`
        + `<td>${esc(a.detail || "")}</td>`
        + `</tr>`;
    }).join("")
    : '<tr><td colspan="5" class="warn">No actions after last login</td></tr>';

  const usersJson = JSON.stringify(users).replace(/</g, "\\u003c");
  const loginEventsJson = JSON.stringify(loginEvents).replace(/</g, "\\u003c");
  const actionEventsJson = JSON.stringify(actionEvents).replace(/</g, "\\u003c");

  const html = `
  <html><head><title>OSINT DB View</title>
  <style>
    body{font-family:monospace;background:#0b1220;color:#d9ebff;padding:16px}
    h1{margin:0 0 10px 0}
    h2{margin:8px 0 10px 0}
    .meta{color:#9dc0e8;font-size:12px;margin-bottom:12px}
    .layout{display:grid;grid-template-columns:360px 1fr;gap:14px;align-items:start}
    .card{background:#071021;border:1px solid #234;padding:10px}
    .panel{max-height:80vh;overflow:auto}
    .userRow{cursor:pointer}
    .userRow:hover{background:#11233f}
    .userRow.active{background:#163a6b}
    .userLink{display:block;color:inherit;text-decoration:none}
    .userLink:hover{text-decoration:none}
    table{width:100%;background:#071021;border-color:#234}
    th{background:#10243f;position:sticky;top:0;z-index:1}
    td,th{font-size:12px}
    .pill{display:inline-block;padding:2px 8px;border:1px solid #335b8b;border-radius:999px;font-size:11px}
    .good{color:#8df0b1}
    .warn{color:#ffd281}
    .bad{color:#ff9aa8}
    @media (max-width: 980px){
      .layout{grid-template-columns:1fr}
    }
  </style></head><body>
    <h1>OSINT Database View (Postgres)</h1>
    <div class="meta">Click a user to reload this view with that user's last login and actions done since that login.</div>

    <div class="layout">
      <div class="card panel">
        <h2>Users With Last Login</h2>
        <table border="1" cellspacing="0" cellpadding="6">
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>Last Login</th>
            </tr>
          </thead>
          <tbody id="usersTbody">${usersTableRowsHtml}</tbody>
        </table>
      </div>

      <div class="card panel">
        <h2 id="selectedTitle">${initialUser ? `User Activity: ${esc(initialUser.username)}` : "User Activity"}</h2>
        <div id="selectedMeta" class="meta">${initialMetaHtml}</div>

        <h3>Actions Since Last Login</h3>
        <table border="1" cellspacing="0" cellpadding="6">
          <thead>
            <tr>
              <th>Time</th>
              <th>Type</th>
              <th>Target</th>
              <th>Status</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody id="sessionActionsTbody">${initialActionRowsHtml}</tbody>
        </table>

        <h3>Recent Login Attempts</h3>
        <table border="1" cellspacing="0" cellpadding="6">
          <thead>
            <tr>
              <th>Login Time</th>
              <th>IP</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody id="loginsTbody">${initialLoginRowsHtml}</tbody>
        </table>
      </div>
    </div>

    <script id="usersData" type="application/json">${usersJson}</script>
    <script id="loginEventsData" type="application/json">${loginEventsJson}</script>
    <script id="actionEventsData" type="application/json">${actionEventsJson}</script>

    <script>
      function readJsonScript(id){
        const el = document.getElementById(id);
        if(!el) return [];
        try {
          return JSON.parse(el.textContent || "[]");
        } catch {
          return [];
        }
      }

      const users = readJsonScript("usersData");
      const loginEvents = readJsonScript("loginEventsData");
      const actionEvents = readJsonScript("actionEventsData");
      let selectedUser = users.length ? users[0].username : null;

      function esc(v){
        return String(v ?? "")
          .replace(/&/g,"&amp;")
          .replace(/</g,"&lt;")
          .replace(/>/g,"&gt;")
          .replace(/\"/g,"&quot;")
          .replace(/'/g,"&#39;");
      }

      function fmtTime(v){
        if(!v) return "never";
        const d = new Date(v);
        if(Number.isNaN(d.getTime())) return String(v);
        return d.toLocaleString();
      }

      function renderUsers(){
        const tbody = document.getElementById("usersTbody");
        if(!tbody) return;
        if(!users.length){
          tbody.innerHTML = "<tr><td colspan=\"3\" class=\"warn\">No users found in database view</td></tr>";
          return;
        }
        tbody.innerHTML = users.map((u)=>{
          const active = u.username === selectedUser ? "active" : "";
          const role = u.role === "admin" ? "<span class=\"pill\">ADMIN</span>" : "<span class=\"pill\">USER</span>";
          return "<tr class=\"userRow " + active + "\" data-user=\"" + esc(u.username) + "\">"+
            "<td>" + esc(u.username) + (Number(u.disabled)===1?" <span class=\"bad\">(disabled)</span>":"") + "</td>"+
            "<td>" + role + "</td>"+
            "<td>" + esc(fmtTime(u.last_login)) + "</td>"+
          "</tr>";
        }).join("");

        tbody.querySelectorAll(".userRow").forEach((row)=>{
          row.addEventListener("click", ()=>{
            selectedUser = row.getAttribute("data-user");
            renderUsers();
            renderUserDetail();
          });
        });
      }

      function renderUserDetail(){
        const user = users.find((u)=>u.username===selectedUser);
        const title = document.getElementById("selectedTitle");
        const meta = document.getElementById("selectedMeta");
        const loginsTbody = document.getElementById("loginsTbody");
        const actionsTbody = document.getElementById("sessionActionsTbody");
        if(!title || !meta || !loginsTbody || !actionsTbody) return;

        if(!user){
          title.textContent = "User Activity";
          meta.textContent = users.length ? "Select a user to inspect activity." : "No user selected.";
          loginsTbody.innerHTML = "<tr><td colspan=\"3\" class=\"warn\">No login records</td></tr>";
          actionsTbody.innerHTML = "<tr><td colspan=\"5\" class=\"warn\">No actions available</td></tr>";
          return;
        }

        const userLogins = loginEvents
          .filter((e)=>e.username===user.username)
          .sort((a,b)=> new Date(b.login_time).getTime() - new Date(a.login_time).getTime());

        const lastLoginIso = user.last_login ? new Date(user.last_login).toISOString() : null;
        const sessionActions = actionEvents
          .filter((e)=>e.username===user.username)
          .filter((e)=>{
            if(!lastLoginIso) return true;
            const t = new Date(e.created_at || e.time).getTime();
            const cutoff = new Date(lastLoginIso).getTime();
            if(Number.isNaN(t) || Number.isNaN(cutoff)) return true;
            return t >= cutoff;
          })
          .sort((a,b)=> new Date(b.created_at || b.time).getTime() - new Date(a.created_at || a.time).getTime())
          .slice(0, 500);

        title.textContent = "User Activity: " + user.username;
        meta.innerHTML = "Email: <b>" + esc(user.email) + "</b> | Role: <b>" + esc(user.role) + "</b> | Last Login: <b>" + esc(fmtTime(user.last_login)) + "</b> | Session Actions: <b>" + sessionActions.length + "</b>";

        loginsTbody.innerHTML = userLogins.slice(0,200).map((l)=>{
          return "<tr>"+
            "<td>" + esc(fmtTime(l.login_time)) + "</td>"+
            "<td>" + esc(l.ip || "n/a") + "</td>"+
            "<td class=\"" + (Number(l.ok)===1?"good":"bad") + "\">" + (Number(l.ok)===1?"success":"failed") + "</td>"+
          "</tr>";
        }).join("") || "<tr><td colspan=\"3\" class=\"warn\">No login records</td></tr>";

        actionsTbody.innerHTML = sessionActions.map((a)=>{
          const st = String(a.status || "").toUpperCase();
          const cls = st === "OK" ? "good" : (st === "WARN" ? "warn" : "bad");
          return "<tr>"+
            "<td>" + esc(fmtTime(a.created_at || a.time)) + "</td>"+
            "<td>" + esc(a.type || "") + "</td>"+
            "<td>" + esc(a.target || "") + "</td>"+
            "<td class=\"" + cls + "\">" + esc(st || "N/A") + "</td>"+
            "<td>" + esc(a.detail || "") + "</td>"+
          "</tr>";
        }).join("") || "<tr><td colspan=\"5\" class=\"warn\">No actions after last login</td></tr>";
      }

      renderUsers();
      renderUserDetail();
    </script>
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

app.get("/api/admin/ai/status", authRequired, adminRequired, asyncWrap(async (req, res) => {
  const counts = await getAdminCounts();
  const lastRun = adminAiState.get(req.user.id) || null;
  res.json({
    ok: true,
    botName: ADMIN_BOT_NAME,
    geminiConfigured: geminiEnabled(),
    model: GEMINI_MODEL,
    counts,
    lastRun: lastRun ? {
      target: lastRun.target,
      team: lastRun.team,
      selections: lastRun.selections,
      risk: lastRun.risk
    } : null
  });
}));

app.post("/api/admin/ai/run", authRequired, adminRequired, asyncWrap(async (req, res) => {
  const target = String(req.body.target || "").trim();
  const team = String(req.body.team || "blue").trim().toLowerCase() === "red" ? "red" : "blue";
  const selections = Array.isArray(req.body.selections) ? req.body.selections : [];
  const workflow = await runAdminAiWorkflow({ target, team, selections });
  adminAiState.set(req.user.id, workflow);
  res.json({
    ok: true,
    botName: ADMIN_BOT_NAME,
    workflow
  });
}));

app.post("/api/admin/ai/chat", authRequired, adminRequired, asyncWrap(async (req, res) => {
  const message = String(req.body.message || "").trim();
  const context = String(req.body.context || "").trim().slice(0, 12000);
  const direct = await handleAdminAiCommand(req, message);
  if (direct) return res.json({ ok: true, botName: ADMIN_BOT_NAME, ...direct });

  const counts = await getAdminCounts();
  const lastRun = adminAiState.get(req.user.id) || null;
  if (!geminiEnabled()) {
    return res.json({
      ok: true,
      botName: ADMIN_BOT_NAME,
      mode: "fallback",
      reply: `${ADMIN_BOT_NAME}: Gemini API is not configured. I can still handle admin commands like show users, show history, db stats, delete user <name>, disable user <name>, enable user <name>, or run <domain> blue dns ssl ports.`
    });
  }

  const prompt = [
    `You are ${ADMIN_BOT_NAME}, an admin-only AI operator inside a security operations platform.`,
    `Current server time: ${new Date().toISOString()}`,
    `Current counts: users=${counts.users}, logins=${counts.logins}, scans=${counts.scans}.`,
    lastRun ? `Latest workflow context: ${JSON.stringify({
      target: lastRun.target,
      team: lastRun.team,
      selections: lastRun.selections,
      risk: lastRun.risk
    })}` : "No saved workflow context yet.",
    context ? `Extra frontend context:\n${context}` : "",
    `User message: ${message}`,
    `Reply naturally and helpfully in markdown. You may answer simple platform questions directly. If the user asks for admin actions, tell them the exact supported command forms. Stay inside authorized security operations and do not provide exploit instructions.`
  ].filter(Boolean).join("\n\n");

  const reply = await callGeminiText(prompt, `You are ${ADMIN_BOT_NAME}. Help the admin understand findings, answer normal platform questions, prioritize next steps, and operate this console safely. You can use the provided current server time when relevant.`);
  res.json({ ok: true, botName: ADMIN_BOT_NAME, mode: "ai", reply });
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
