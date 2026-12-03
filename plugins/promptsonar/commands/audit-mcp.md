---
description: Audit the MCP servers configured for Claude Code, Claude Desktop, Cursor and VS Code, or one config file
argument-hint: "[mcp config file]"
---

Run `npx -y @promptsonar/cli@^1.6.0 audit-mcp $ARGUMENTS` with the Bash tool and
show the result. For each server with critical or high findings, explain the
risk in one sentence and the concrete fix (pin the package version, narrow the
filesystem scope, move the token out of the config, ...).
