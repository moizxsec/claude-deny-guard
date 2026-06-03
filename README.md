# deny-guard

A **PreToolUse hook** for [Claude Code](https://github.com/anthropics/claude-code) that
enforces a deny-list which the **native `permissions.deny` setting currently fails to
enforce**.

This is the workaround named as "the only reliable" one in the upstream bug report
([#6699](https://github.com/anthropics/claude-code/issues/6699)), packaged so any project
can drop it in.

## Why this exists

Several open Claude Code issues report that deny rules in `settings.json` are silently
ignored:

| Issue | Problem |
| --- | --- |
| [#6699](https://github.com/anthropics/claude-code/issues/6699) | `deny` permissions not enforced; Claude reads `.env` ignoring the rule |
| [#11226](https://github.com/anthropics/claude-code/issues/11226) | Edit/Write can modify hook scripts despite `permissions.deny`, bypassing restrictions |
| [#28812](https://github.com/anthropics/claude-code/issues/28812) | A hook returning `allow` as fallthrough silently replaces the native prompt |
| [#37210](https://github.com/anthropics/claude-code/issues/37210) | A well-formed hook deny (exit 2) ignored for the Edit tool |
| [#52822](https://github.com/anthropics/claude-code/issues/52822) | Regression: hook `allow` no longer suppresses the native prompt |

These live in Claude Code's **closed core** — they cannot be fixed by a community PR.
A PreToolUse hook is the documented enforcement seam external tools have, so deny-guard
implements enforcement there.

## What it does

- Blocks **Read / Edit / Write / MultiEdit / NotebookEdit** on any path matching a deny
  glob (default: `.env`, `*.pem`, `*.key`, `id_rsa`, `.aws/credentials`, `.ssh/**`,
  `secrets/**`).
- Blocks **Bash** commands that match a denied command regex (default: `curl`, `wget`) or
  that reference a denied path anywhere in the command line (defends `cat .env`).
- **Self-protects** (addresses #11226): denies Edit/Write to the hook itself, its config,
  and `.claude/settings.json` / `settings.local.json` unless `allowSelfEdit: true`.
- **Fails safe on the allow path** (addresses #28812 / #52822): on allow it stays silent
  and exits 0 — it never emits an `allow` decision, so it cannot suppress the native
  permission prompt for other tools.
- Emits both the modern `permissionDecision: "deny"` JSON **and** exit code 2, so it
  enforces on old and new clients (addresses #37210).

## Install

### As a plugin
Copy this directory into your Claude Code plugins location, or reference it from a
marketplace. The `.claude-plugin/plugin.json` wires the hook automatically.

### Manual (no plugin)
1. Copy `hooks/deny-guard.mjs` to `.claude/hooks/deny-guard.mjs` in your project.
2. Merge the `hooks` block from [`settings.example.json`](./settings.example.json) into
   your `.claude/settings.json`.
3. (Optional) Copy `deny-guard.config.json` to `.claude/deny-guard.config.json` and edit.

Requires Node 18+ (ships with Claude Code's runtime). Zero dependencies.

## Configuration

Config is read from `.claude/deny-guard.config.json` (project) and
`~/.claude/deny-guard.config.json` (user). Lists are unioned with the built-in defaults.

```json
{
  "paths": ["**/.env", "**/*.key", "**/secrets/**"],
  "commands": ["(^|\\s)curl(\\s|$)"],
  "allowSelfEdit": false
}
```

- `paths` — globs (`**`, `*`, `?`) matched against absolute and project-relative paths.
- `commands` — regex strings matched against the full Bash command line.
- `allowSelfEdit` — when `true`, lets Claude edit the guard/settings files. Default `false`.

## Test

```bash
node test/run-tests.mjs
```

17 black-box cases covering reads, writes, self-protection, and Bash interception.

## Limitations

- Bash interception is token-based; deliberately obfuscated commands
  (`c""at .e''nv`, base64-piped reads) can evade it. It raises cost, not a sandbox.
- Does not replace OS-level file permissions for a fully untrusted agent.

## License

MIT — see [LICENSE](./LICENSE).
