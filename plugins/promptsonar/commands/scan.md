---
description: Scan a folder or file for prompt injection, secrets, download-and-execute and other risks in prompts, skills and agent instructions
argument-hint: "[path, default .]"
---

Run `npx -y @promptsonar/cli@^1.6.0 scan $ARGUMENTS` with the Bash tool (use `.`
as the path if none was given) and
summarize the critical and high findings by file and line, most severe first.
Findings marked as quoted examples or documentation are MEDIUM or LOW by design;
mention them only if there is nothing more severe.
