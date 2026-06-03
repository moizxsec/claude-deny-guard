#!/usr/bin/env node
/**
 * deny-guard — PreToolUse hook that enforces a deny-list Claude Code's
 * native `permissions.deny` currently drops (see anthropics/claude-code
 * issues #6699, #11226, #28812, #37210, #52822).
 *
 * It is the "only reliable workaround" named in #6699, packaged so any
 * project can drop it in. Pure Node, zero dependencies.
 *
 * Behaviour:
 *   - Reads the PreToolUse JSON payload from stdin.
 *   - Loads deny rules from `.claude/deny-guard.config.json` (project) and/or
 *     `~/.claude/deny-guard.config.json` (user). Project rules win on conflict;
 *     both lists are unioned.
 *   - Blocks file tools (Read/Edit/Write/MultiEdit/NotebookEdit) whose target
 *     path matches a `paths` glob.
 *   - Blocks Bash commands that (a) match a `commands` regex, or (b) reference a
 *     denied path anywhere in the command string (defends `cat .env`, etc).
 *   - Self-protects: edits to the hook script, the config, and settings files
 *     are denied unless `allowSelfEdit` is true (defends #11226).
 *
 * Exit contract: emits the modern PreToolUse JSON decision on stdout AND uses
 * exit code 2 as a belt-and-suspenders deny for older clients. Allow = exit 0,
 * no output (falls through to native permission flow).
 */

import { readFileSync, existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve, isAbsolute, normalize } from "node:path";

const FILE_TOOLS = new Set([
  "Read",
  "Edit",
  "Write",
  "MultiEdit",
  "NotebookEdit",
]);

// --- read stdin ------------------------------------------------------------
function readStdin() {
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function parsePayload(raw) {
  try {
    return JSON.parse(raw || "{}");
  } catch {
    return {};
  }
}

// --- config ----------------------------------------------------------------
const DEFAULT_CONFIG = {
  // glob patterns, matched against both absolute and cwd-relative target paths
  paths: [
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa",
    "**/.aws/credentials",
    "**/.ssh/**",
    "**/secrets/**",
  ],
  // regexes (string form) matched against the full Bash command line
  commands: [
    "(^|\\s)curl(\\s|$)",
    "(^|\\s)wget(\\s|$)",
  ],
  // when false, Edit/Write to this hook, its config, or settings files is denied
  allowSelfEdit: false,
};

function loadConfigFile(path) {
  if (!path || !existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    process.stderr.write(`deny-guard: bad config at ${path}: ${e.message}\n`);
    return null;
  }
}

function loadConfig(cwd) {
  const userCfg = loadConfigFile(join(homedir(), ".claude", "deny-guard.config.json"));
  const projCfg = loadConfigFile(join(cwd, ".claude", "deny-guard.config.json"));
  const merged = { ...DEFAULT_CONFIG };
  const union = (a = [], b = []) => Array.from(new Set([...a, ...b]));
  if (userCfg) {
    merged.paths = union(merged.paths, userCfg.paths);
    merged.commands = union(merged.commands, userCfg.commands);
    if (typeof userCfg.allowSelfEdit === "boolean") merged.allowSelfEdit = userCfg.allowSelfEdit;
  }
  if (projCfg) {
    merged.paths = union(merged.paths, projCfg.paths);
    merged.commands = union(merged.commands, projCfg.commands);
    if (typeof projCfg.allowSelfEdit === "boolean") merged.allowSelfEdit = projCfg.allowSelfEdit;
  }
  return merged;
}

// --- glob matching ---------------------------------------------------------
// Minimal glob: ** => any chars incl /, * => any chars except /, ? => one char.
function globToRegExp(glob) {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        re += ".*";
        i++;
        if (glob[i + 1] === "/") i++; // collapse **/ so it can match zero dirs
      } else {
        re += "[^/]*";
      }
    } else if (c === "?") {
      re += "[^/]";
    } else if ("\\^$.|+()[]{}".includes(c)) {
      re += "\\" + c;
    } else {
      re += c;
    }
  }
  return new RegExp("^" + re + "$");
}

function pathCandidates(p, cwd) {
  const norm = normalize(p);
  const abs = isAbsolute(norm) ? norm : resolve(cwd, norm);
  const out = new Set([norm, abs]);
  // also a cwd-relative form so `**/.env` matches an absolute path under cwd
  if (abs.startsWith(cwd)) out.add(abs.slice(cwd.length).replace(/^[/\\]/, ""));
  return [...out];
}

function matchesAnyGlob(p, globs, cwd) {
  const cands = pathCandidates(p, cwd);
  for (const g of globs) {
    const re = globToRegExp(g);
    for (const c of cands) if (re.test(c)) return g;
  }
  return null;
}

// --- self-protection -------------------------------------------------------
function isSelfPath(p, cwd) {
  const cands = pathCandidates(p, cwd).map((c) => c.replace(/\\/g, "/"));
  return cands.some(
    (c) =>
      c.includes("deny-guard.mjs") ||
      c.includes("deny-guard.config.json") ||
      c.endsWith(".claude/settings.json") ||
      c.endsWith(".claude/settings.local.json") ||
      c.endsWith(".claude/hooks"),
  );
}

// --- decision --------------------------------------------------------------
function extractPaths(toolName, input) {
  if (!input || typeof input !== "object") return [];
  const paths = [];
  if (typeof input.file_path === "string") paths.push(input.file_path);
  if (typeof input.notebook_path === "string") paths.push(input.notebook_path);
  if (Array.isArray(input.edits)) {
    // MultiEdit shares file_path; nothing extra needed
  }
  return paths;
}

function decide(payload) {
  const cwd = payload.cwd || process.cwd();
  const cfg = loadConfig(cwd);
  const tool = payload.tool_name;
  const input = payload.tool_input || {};

  if (FILE_TOOLS.has(tool)) {
    const paths = extractPaths(tool, input);
    const mutating = tool !== "Read";
    for (const p of paths) {
      if (!cfg.allowSelfEdit && mutating && isSelfPath(p, cwd)) {
        return deny(`deny-guard: ${tool} of guard/settings file '${p}' blocked (allowSelfEdit=false). Protects the enforcement layer itself.`);
      }
      const hit = matchesAnyGlob(p, cfg.paths, cwd);
      if (hit) return deny(`deny-guard: ${tool} of '${p}' blocked by deny rule '${hit}'.`);
    }
    return allow();
  }

  if (tool === "Bash") {
    const cmd = typeof input.command === "string" ? input.command : "";
    for (const rx of cfg.commands) {
      let re;
      try {
        re = new RegExp(rx);
      } catch {
        continue;
      }
      if (re.test(cmd)) return deny(`deny-guard: Bash command blocked by rule /${rx}/.`);
    }
    // path references inside the command (cat .env, less secrets/x, etc.)
    for (const g of cfg.paths) {
      const re = globToRegExp(g);
      // tokenize on whitespace and shell separators
      const tokens = cmd.split(/[\s;|&><()'"`]+/).filter(Boolean);
      for (const t of tokens) {
        for (const c of pathCandidates(t, cwd)) {
          if (re.test(c)) {
            return deny(`deny-guard: Bash command references denied path '${t}' (rule '${g}').`);
          }
        }
      }
    }
    return allow();
  }

  return allow();
}

function deny(reason) {
  return { decision: "deny", reason };
}
function allow() {
  return { decision: "allow" };
}

// --- main ------------------------------------------------------------------
const payload = parsePayload(readStdin());
const result = decide(payload);

if (result.decision === "deny") {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: result.reason,
      },
    }) + "\n",
  );
  process.stderr.write(result.reason + "\n");
  process.exit(2); // legacy-client fallback
}

// allow: stay silent, fall through to native permission flow
process.exit(0);
