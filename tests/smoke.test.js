"use strict";
// Smoke test that does not start the server: validates module syntax and package metadata.
const fs = require("node:fs");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
if (!pkg.scripts || pkg.scripts.start !== "node server.js") throw new Error("Missing start script");
new Function(fs.readFileSync(path.join(root, "server.js"), "utf8"));
console.log("smoke ok");
