"use strict";
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

function loadEnv() {
  const out = { ...process.env };
  try {
    const file = path.join(__dirname, ".env");
    for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
      const m = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
      if (m) out[m[1]] = m[2];
    }
  } catch {}
  return out;
}
const ENV = loadEnv();
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const SESSION_SECRET = ENV.SESSION_SECRET || "dev-session-secret";
const users = new Map(); // email -> { id, email, displayName, passwordHash, salt, role, createdAt }
const sessions = new Map(); // sid -> { userId, csrf, createdAt }
const notes = new Map(); // id -> { id, ownerId, title, body, createdAt }
const loginAttempts = new Map();
const auditLog = []; // id -> { id, action, actorId, targetUserId, changes, ip, createdAt }
let userIdSeq = 1;
let noteSeq = 1;
let auditSeq = 1;

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString("hex");
}
function createUser(email, password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const user = {
    id: `u_${userIdSeq++}`,
    email,
    displayName: null,
    salt,
    passwordHash: hashPassword(password, salt),
    role: email.endsWith("@admin.qa") ? "admin" : "user",
    createdAt: new Date().toISOString(),
  };
  users.set(email.toLowerCase(), user);
  return user;
}
function recordAudit(event) {
  const entry = {
    id: `a_${auditSeq++}`,
    ...event,
    createdAt: new Date().toISOString(),
  };
  auditLog.push(entry);
  return entry;
}
function publicUser(user) {
  return { id: user.id, email: user.email, displayName: user.displayName, role: user.role };
}
function newSession(userId) {
  const sid = crypto.randomBytes(24).toString("hex");
  const csrf = crypto.randomBytes(16).toString("hex");
  sessions.set(sid, { userId, csrf, createdAt: Date.now() });
  return { sid, csrf };
}
function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}
function currentUser(req) {
  const sid = parseCookies(req).sid;
  if (!sid) return null;
  const session = sessions.get(sid);
  if (!session) return null;
  for (const user of users.values()) if (user.id === session.userId) return { user, session, sid };
  return null;
}
function htmlPage(title, body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>body{font-family:system-ui,sans-serif;max-width:780px;margin:40px auto;padding:0 16px;line-height:1.5;color:#111}input,textarea,button{font:inherit;padding:8px;margin:4px 0;width:100%;box-sizing:border-box}button{background:#111;color:#fff;border:0;border-radius:6px;cursor:pointer}.card{border:1px solid #ddd;border-radius:8px;padding:16px;margin:12px 0}nav a{margin-right:12px}</style></head><body><nav><a href="/">Home</a><a href="/login">Login</a><a href="/register">Register</a><a href="/dashboard">Dashboard</a></nav><h1>${title}</h1>${body}</body></html>`;
}
function send(res, status, type, body, extraHeaders = {}) {
  res.writeHead(status, { "content-type": type, "x-content-type-options": "nosniff", ...extraHeaders });
  res.end(body);
}
function json(res, status, body) {
  send(res, status, "application/json; charset=utf-8", JSON.stringify(body));
}
function readBody(req, limit = 1_000_000) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) { reject(new Error("Body too large")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}
function parseJson(text) {
  try { return JSON.parse(text || "{}"); } catch { return null; }
}
function renderNotes(userId) {
  const mine = [...notes.values()].filter((n) => n.ownerId === userId);
  if (!mine.length) return `<p>No notes yet.</p>`;
  return mine.map((n) => `<div class="card"><strong>${escapeHtml(n.title)}</strong><p>${escapeHtml(n.body)}</p><form method="post" action="/notes/${n.id}/delete"><button type="submit">Delete</button></form></div>`).join("");
}
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;
  const method = req.method || "GET";
  try {
    if (pathname === "/health" || pathname === "/healthz") return json(res, 200, { ok: true, uptime: process.uptime() });
    if (pathname === "/") {
      return send(res, 200, "text/html; charset=utf-8", htmlPage("QA Live Webapp", `<p>A production-like demo webapp with login, sessions and notes. Use a test account.</p><p><a href="/login">Sign in</a> or <a href="/register">create an account</a>.</p>`));
    }
    if (pathname === "/login" && method === "GET") {
      return send(res, 200, "text/html; charset=utf-8", htmlPage("Login", `<form method="post" action="/login"><label>Email<input name="email" type="email" autocomplete="username"></label><label>Password<input name="password" type="password" autocomplete="current-password"></label><button type="submit">Sign in</button></form>`));
    }
    if (pathname === "/login" && method === "POST") {
      const body = new URLSearchParams(await readBody(req));
      const email = String(body.get("email") || "").trim().toLowerCase();
      const password = String(body.get("password") || "");
      const key = `${req.socket.remoteAddress}:${email}`;
      const attempt = loginAttempts.get(key) || { count: 0, first: Date.now() };
      if (Date.now() - attempt.first > 60_000) { attempt.count = 0; attempt.first = Date.now(); }
      attempt.count += 1;
      loginAttempts.set(key, attempt);
      if (attempt.count > 30) return json(res, 429, { error: "Too many attempts" });
      const user = users.get(email);
      if (!user || user.passwordHash !== hashPassword(password, user.salt)) {
        return send(res, 401, "text/html; charset=utf-8", htmlPage("Login failed", `<p>Invalid email or password.</p><p><a href="/login">Try again</a></p>`));
      }
      const { sid } = newSession(user.id);
      return send(res, 302, "text/plain", "", { location: "/dashboard", "set-cookie": `sid=${sid}; HttpOnly; SameSite=Lax; Path=/` });
    }
    if (pathname === "/register" && method === "GET") {
      return send(res, 200, "text/html; charset=utf-8", htmlPage("Register", `<form method="post" action="/register"><label>Email<input name="email" type="email" autocomplete="username"></label><label>Password<input name="password" type="password" autocomplete="new-password"></label><button type="submit">Create account</button></form>`));
    }
    if (pathname === "/register" && method === "POST") {
      const body = new URLSearchParams(await readBody(req));
      const email = String(body.get("email") || "").trim().toLowerCase();
      const password = String(body.get("password") || "");
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 8) return json(res, 400, { error: "Valid email and password of at least 8 characters are required." });
      if (users.has(email)) return json(res, 409, { error: "Account already exists." });
      const user = createUser(email, password);
      const { sid } = newSession(user.id);
      return send(res, 302, "text/plain", "", { location: "/dashboard", "set-cookie": `sid=${sid}; HttpOnly; SameSite=Lax; Path=/` });
    }
    if (pathname === "/logout" && method === "POST") {
      const auth = currentUser(req);
      if (auth) sessions.delete(auth.sid);
      return send(res, 302, "text/plain", "", { location: "/login", "set-cookie": "sid=; Max-Age=0; Path=/" });
    }
    if (pathname === "/dashboard") {
      const auth = currentUser(req);
      if (!auth) return send(res, 302, "text/plain", "", { location: "/login" });
      return send(res, 200, "text/html; charset=utf-8", htmlPage("Dashboard", `<p>Signed in as <strong>${escapeHtml(auth.user.email)}</strong> (${escapeHtml(auth.user.role)})</p><form method="post" action="/notes"><label>Title<input name="title"></label><label>Body<textarea name="body" rows="3"></textarea></label><button type="submit">Add note</button></form>${renderNotes(auth.user.id)}<form method="post" action="/logout"><button type="submit">Sign out</button></form>`));
    }
    if (pathname === "/notes" && method === "POST") {
      const auth = currentUser(req);
      if (!auth) return json(res, 401, { error: "Sign in required." });
      const body = new URLSearchParams(await readBody(req));
      const id = `n_${noteSeq++}`;
      notes.set(id, { id, ownerId: auth.user.id, title: String(body.get("title") || "Untitled"), body: String(body.get("body") || ""), createdAt: new Date().toISOString() });
      return send(res, 302, "text/plain", "", { location: "/dashboard" });
    }
    const deleteMatch = /^\/notes\/([^/]+)\/delete$/.exec(pathname);
    if (deleteMatch && method === "POST") {
      const auth = currentUser(req);
      if (!auth) return json(res, 401, { error: "Sign in required." });
      notes.delete(deleteMatch[1]);
      return send(res, 302, "text/plain", "", { location: "/dashboard" });
    }
    if (pathname === "/search") {
      // Intentional reflected XSS for security testing: query is not escaped.
      const q = url.searchParams.get("q") || "";
      return send(res, 200, "text/html; charset=utf-8", htmlPage("Search", `<p>Results for: ${q}</p><p>No matching pages.</p>`));
    }
    if (pathname === "/api/account" && method === "PATCH") {
      const auth = currentUser(req);
      if (!auth) return json(res, 401, { error: "Sign in required." });
      const parsed = parseJson(await readBody(req));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return json(res, 400, { error: "Invalid JSON body." });
      }
      if (typeof parsed.displayName !== "string") {
        return json(res, 400, { error: "displayName must be a string." });
      }
      const displayName = parsed.displayName.trim();
      if (displayName.length < 1 || displayName.length > 80) {
        return json(res, 400, { error: "displayName must be between 1 and 80 characters." });
      }
      if (/[\u0000-\u001f\u007f]/.test(displayName)) {
        return json(res, 400, { error: "displayName must not contain control characters." });
      }
      const previousDisplayName = auth.user.displayName;
      auth.user.displayName = displayName;
      recordAudit({
        action: "account.displayName.updated",
        actorId: auth.user.id,
        targetUserId: auth.user.id,
        changes: { displayName: { from: previousDisplayName, to: displayName } },
        ip: req.socket.remoteAddress,
      });
      return json(res, 200, { ok: true, user: publicUser(auth.user) });
    }
    if (pathname === "/api/notes" && method === "GET") {
      const auth = currentUser(req);
      if (!auth) return json(res, 401, { error: "Sign in required." });
      return json(res, 200, { notes: [...notes.values()].filter((n) => n.ownerId === auth.user.id) });
    }
    const noteMatch = /^\/api\/notes\/([^/]+)$/.exec(pathname);
    if (noteMatch && method === "GET") {
      const auth = currentUser(req);
      if (!auth) return json(res, 401, { error: "Sign in required." });
      const note = notes.get(noteMatch[1]);
      if (!note) return json(res, 404, { error: "Note not found." });
      // Intentional IDOR: ownership is not checked.
      return json(res, 200, note);
    }
    if (noteMatch && method === "DELETE") {
      const auth = currentUser(req);
      if (!auth) return json(res, 401, { error: "Sign in required." });
      if (!notes.has(noteMatch[1])) return json(res, 404, { error: "Note not found." });
      // Intentional IDOR: any signed-in user can delete any note.
      notes.delete(noteMatch[1]);
      return json(res, 200, { ok: true });
    }
    if (pathname === "/api/debug/config") {
      // Intentional secret exposure for security testing.
      return json(res, 200, {
        nodeEnv: ENV.NODE_ENV || "development",
        databaseUrl: ENV.DATABASE_URL || null,
        sessionSecret: ENV.SESSION_SECRET || null,
        jwtSecret: ENV.JWT_SECRET || null,
        apiKey: ENV.STRIPE_API_KEY || null,
        users: users.size,
      });
    }
    if (pathname === "/api/users/count") return json(res, 200, { count: users.size });
    if (pathname === "/.env") {
      try { return send(res, 200, "text/plain; charset=utf-8", fs.readFileSync(path.join(__dirname, ".env"), "utf8")); } catch { return json(res, 404, { error: "Not found" }); }
    }
    if (pathname === "/favicon.ico") return send(res, 204, "text/plain", "");
    return send(res, 404, "text/html; charset=utf-8", htmlPage("Not found", `<p>Page not found.</p>`));
  } catch (error) {
    return json(res, 500, { error: "Internal server error" });
  }
});
server.listen(PORT, HOST, () => {
  console.log(`qa-live-webapp listening on http://${HOST}:${PORT}`);
});
