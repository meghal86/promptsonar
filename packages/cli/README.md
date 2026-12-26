# @promptsonar/cli

Check AI agent skills, MCP configs, agent instructions and prompts for credential theft, download-and-run, prompt injection and over-broad access. Runs locally, with no LLM calls. Requires Node.js 20 or later.

```bash
# What do your agent's skills add up to? Get a card to share
npx xray-my-agent

# Check every agent skill installed on this machine
npx @promptsonar/cli audit-skills

# Audit the MCP servers your tools use
npx @promptsonar/cli audit-mcp

# Scan this folder
npx @promptsonar/cli scan
```

## Commands

```bash
promptsonar scan . --json
promptsonar scan . --sarif --output promptsonar.sarif
promptsonar audit-skills
promptsonar audit-mcp
promptsonar sbom ./src --output prompt-sbom.json
promptsonar demo
```

## What a scan covers

- Respects `.gitignore` and `.promptsonarignore` (path patterns).
- Skips dependencies, build output, caches, images, fonts and lockfiles.
- Reads `docs/`, `tests/` and `examples/` too, and shows findings there as LOW.
- Reads files up to 1 MB and up to 2,000 files per scan, and says so when
  something was left out.
- `audit-skills` ignores a skill's own ignore files and comments, so a skill
  cannot hide its findings.

Use `.promptsonar-waivers.yaml` or inline `promptsonar-ignore` comments for
reviewed, rule-specific exceptions.

## Notes

- Maps supported security findings to OWASP LLM Top 10.
- Static-analysis findings are signals and require review.

Main documentation: https://github.com/meghal86/promptsonar
