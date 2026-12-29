"use strict";
// Smoke test: validates module syntax and package metadata, then exercises the
// PATCH /api/account endpoint against a live server on an ephemeral local port.
const fs = require("node:fs");
const path = require("node:path");
const net = require("node:net");
const { spawn } = require("node:child_process");

const root = path.resolve(__dirname, "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
if (!pkg.scripts || pkg.scripts.start !== "node server.js") throw new Error("Missing start script");
new Function(fs.readFileSync(path.join(root, "server.js"), "utf8"));

function getFreePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function waitForHealth(baseUrl, child) {
  for (let i = 0; i < 100; i += 1) {
    if (child.exitCode !== null) throw new Error(`Server exited early with code ${child.exitCode}`);
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return;
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error("Timed out waiting for server health");
}

async function runAccountSmoke() {
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ["server.js"], {
    cwd: root,
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1" },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
  try {
    await waitForHealth(baseUrl, child);

    const unauthenticated = await fetch(`${baseUrl}/api/account`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ displayName: "No Session" }),
    });
    assert(unauthenticated.status === 401, `Expected 401 without session, got ${unauthenticated.status}`);

    const email = `smoke_${Date.now()}@example.com`;
    const register = await fetch(`${baseUrl}/register`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ email, password: "correct-horse-smoke" }).toString(),
      redirect: "manual",
    });
    assert(register.status === 302, `Expected 302 from register, got ${register.status}`);
    const setCookie = register.headers.get("set-cookie") || "";
    const sidCookie = setCookie.split(";")[0];
    assert(sidCookie.startsWith("sid="), `Expected sid cookie, got: ${setCookie}`);

    const invalidBodies = [
      [{ displayName: "" }, "empty"],
      [{ displayName: "x".repeat(81) }, "overlong"],
      [{ displayName: 42 }, "non-string"],
      [{ displayName: "bad\nname" }, "control character"],
    ];
    for (const [payload, label] of invalidBodies) {
      const res = await fetch(`${baseUrl}/api/account`, {
        method: "PATCH",
        headers: { "content-type": "application/json", cookie: sidCookie },
        body: JSON.stringify(payload),
      });
      assert(res.status === 400, `Expected 400 for ${label} displayName, got ${res.status}`);
    }

    const malformed = await fetch(`${baseUrl}/api/account`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: sidCookie },
      body: "{not-json",
    });
    assert(malformed.status === 400, `Expected 400 for malformed JSON, got ${malformed.status}`);

    const update = await fetch(`${baseUrl}/api/account`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: sidCookie },
      body: JSON.stringify({ displayName: "  Ada Lovelace  " }),
    });
    assert(update.status === 200, `Expected 200 from PATCH /api/account, got ${update.status}`);
    const updated = await update.json();
    assert(updated.ok === true, "Expected ok: true in update response");
    assert(updated.user && updated.user.displayName === "Ada Lovelace", "Expected trimmed displayName update");
    assert(updated.user.email === email, "Expected response to describe the signed-in user");
    assert(!("passwordHash" in updated.user) && !("salt" in updated.user), "Response must not leak password data");
  } finally {
    child.kill("SIGTERM");
    await new Promise((resolve) => child.once("exit", resolve));
  }
  if (stderr.trim()) console.error(stderr.trim());
}

runAccountSmoke()
  .then(() => console.log("smoke ok"))
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
