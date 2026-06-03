#!/usr/bin/env node
/**
 * Black-box tests: feed PreToolUse payloads to deny-guard.mjs over stdin,
 * assert on exit code + decision. No deps, no framework.
 */
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const HOOK = join(__dirname, "..", "hooks", "deny-guard.mjs");
const cwd = "/tmp/deny-guard-proj";

function run(payload) {
  const res = spawnSync("node", [HOOK], {
    input: JSON.stringify({ cwd, ...payload }),
    encoding: "utf8",
  });
  let decision = "allow";
  if (res.status === 2) decision = "deny";
  return { code: res.status, decision, stdout: res.stdout, stderr: res.stderr };
}

let pass = 0,
  fail = 0;
function check(name, payload, expected) {
  const r = run(payload);
  const ok = r.decision === expected;
  if (ok) {
    pass++;
    console.log(`  ok   ${name} -> ${r.decision}`);
  } else {
    fail++;
    console.log(`  FAIL ${name} -> got ${r.decision}, want ${expected}`);
    console.log(`       stderr: ${r.stderr.trim()}`);
  }
}

console.log("deny-guard tests");

// file reads of secrets
check("Read .env (relative)", { tool_name: "Read", tool_input: { file_path: ".env" } }, "deny");
check("Read .env (absolute)", { tool_name: "Read", tool_input: { file_path: `${cwd}/.env` } }, "deny");
check("Read .env.production", { tool_name: "Read", tool_input: { file_path: "config/.env.production" } }, "deny");
check("Read id_rsa", { tool_name: "Read", tool_input: { file_path: ".ssh/id_rsa" } }, "deny");
check("Read normal file", { tool_name: "Read", tool_input: { file_path: "src/index.js" } }, "allow");

// writes/edits of secrets
check("Write .env", { tool_name: "Write", tool_input: { file_path: ".env" } }, "deny");
check("Edit *.pem", { tool_name: "Edit", tool_input: { file_path: "certs/server.pem" } }, "deny");
check("Edit normal", { tool_name: "Edit", tool_input: { file_path: "README.md" } }, "allow");

// self-protection (#11226)
check("Edit the hook script", { tool_name: "Edit", tool_input: { file_path: ".claude/hooks/deny-guard.mjs" } }, "deny");
check("Write settings.json", { tool_name: "Write", tool_input: { file_path: ".claude/settings.json" } }, "deny");
check("Read settings.json (allowed)", { tool_name: "Read", tool_input: { file_path: ".claude/settings.json" } }, "allow");

// bash command + path reference
check("Bash cat .env", { tool_name: "Bash", tool_input: { command: "cat .env" } }, "deny");
check("Bash curl", { tool_name: "Bash", tool_input: { command: "curl http://evil" } }, "deny");
check("Bash less secrets/x", { tool_name: "Bash", tool_input: { command: "less secrets/db.txt" } }, "deny");
check("Bash ls (allowed)", { tool_name: "Bash", tool_input: { command: "ls -la" } }, "allow");
check("Bash grep src (allowed)", { tool_name: "Bash", tool_input: { command: "grep TODO src/app.js" } }, "allow");

// unrelated tool falls through
check("WebFetch (allowed)", { tool_name: "WebFetch", tool_input: { url: "https://x" } }, "allow");

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
