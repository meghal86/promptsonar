# PromptSonar plugin for Claude Code

Checks every agent skill before Claude loads it, and audits the skills and MCP
servers you have installed. Local and deterministic: no LLM calls, nothing
leaves your machine.

## Install

```text
/plugin marketplace add meghal86/promptsonar
/plugin install promptsonar@promptsonar
```

Requires Node.js 20 or later (the plugin runs `@promptsonar/cli` through `npx`).

## What it does

- **Skill guard (automatic).** Before Claude loads a skill, PromptSonar scans
  the skill's folder. If it finds a critical issue (a hidden download-and-run
  command, credential exfiltration, a password-protected "prerequisite"
  download, prompt injection), Claude Code asks you before the skill is loaded
  and shows the findings. It also asks when a
  skill contains files it cannot read, such as compiled code. Results are cached until the skill's files change.
  Set `PROMPTSONAR_SKILL_GUARD=deny` to refuse such skills outright, or `off` to
  turn the guard off. A check that takes too long asks you instead of passing.
  If the scanner cannot start at all (for example, no network on first use), the
  skill loads as usual.
- **`/promptsonar:audit-skills [folder]`** checks every installed skill (Claude
  Code skills and plugins, Codex, OpenCode, Hermes, Gemini, this project), or
  one folder, and rates each BLOCK, REVIEW or OK.
- **`/promptsonar:audit-mcp [file]`** audits your MCP server configs.
- **`/promptsonar:scan [path]`** scans prompts, skills and agent instructions.
- **Check before install** (skill). When you ask Claude to install a skill,
  plugin or MCP server, it checks the files first and shows the verdict.

Typing `/skill-name` yourself does not go through the guard (Claude Code does
not run tool hooks for skills you invoke directly); run
`/promptsonar:audit-skills` to check those.

## What it runs and sends

- The hook and commands run one npm package, `@promptsonar/cli`, at the exact
  version pinned in this plugin, through `npx`. The first run downloads it (and
  its dependencies) from npm; after that it comes from npm's cache.
- It reads skill folders and MCP config files. It writes one cache file,
  `~/.cache/promptsonar/skill-guard.json`, holding results and file hashes.
- It sends nothing: no telemetry, no LLM calls, no uploads.

## Accuracy

Measured on 100 real malicious skills from the 2026 ClawHavoc campaign and on
hundreds of published clean skills; see the
[benchmark](https://github.com/meghal86/promptsonar/tree/main/benchmarks/skills).
PromptSonar is static analysis: OK means no known-bad pattern was found, not
that a skill is proven safe.
