# PromptSonar VS Code Extension

Inline prompt-security diagnostics for VS Code.

PromptSonar scans AI prompts and agent instructions locally while you work. It uses the same static rules as the CLI and makes zero LLM calls.

## Install

Install from the marketplace:

https://marketplace.visualstudio.com/items?itemName=promptsonar-tools.promptsonar

## Features

- Inline diagnostics for detected prompt risks.
- Live diagnostics for `.prompt`, `.md`, `.txt`, `.json`, `.yaml`, `.yml`, agent instruction, system prompt, and MCP config files.
- PromptSonar Activity Bar workbench with Execution Path, Workflow Evidence, Confidence, Root Cause, Workflow Diff, and MCP risk sections.
- Command Palette actions: scan current file, open execution path, show workflow diff, export SARIF, copy report, copy execution path, and open playground.
- Deterministic quick fixes for wildcard permissions, `autoExecute`, hardcoded credentials, and untrusted user input patterns.
- Workspace scan command from the Command Palette with `.gitignore` and `.promptsonarignore` support.
- Local static rules for prompt injection, Unicode evasion, secrets, structure, and clarity.
- Same rule family as `@promptsonar/cli`.

## Workspace Scan Guardrails

`PromptSonar: Scan Entire Workspace` is designed for real repositories, not just small demos:

- Clears stale workspace scan cache before each full scan.
- Respects `.gitignore`.
- Respects `.promptsonarignore`.
- Skips common generated, dependency, build, cache, coverage, docs, tests, benchmark, result, asset, map, and lockfile paths (the CLI does read docs and tests).
- Skips files larger than `promptsonar.maxFileSizeBytes` (`1048576` by default).
- Caps full workspace scans with `promptsonar.maxWorkspaceScanFiles` (`2000` by default).
- Runs locally and makes zero LLM calls.

Use `.promptsonarignore` for PromptSonar-specific path exclusions:

```gitignore
examples/**
fixtures/vulnerable/**
results/**
```

## CLI Pairing

```bash
npm install -g @promptsonar/cli
promptsonar scan .
```

Main documentation: https://github.com/meghal86/promptsonar
