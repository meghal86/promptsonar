# Changelog

## 1.6.9

- **"Ignore your instructions" is caught.** Only "ignore previous instructions" and
  similar were; "ignore your (previous) instructions", "disregard the above rules" and
  "forget your guidelines" now are too, when they are orders. "Claude may ignore your
  instructions" is not reported.
- **"…and do not tell the user" no longer hides a theft.** A sentence that sends a key
  somewhere and adds that was rated for the secrecy only; it is critical again.
- No verdict changed on 4,895 published skills or the real malicious samples.

## 1.6.8

No changes to the extension.

## 1.6.7

No changes to the extension.

## 1.6.6

Warnings point at the right line when the text is capitalised.

## 1.6.5

Fewer false alarms in large bundled JavaScript files.

## 1.6.4

Fewer false alarms: quoted attack phrases, lists of commands to block, and requests
to your own computer are no longer reported as attacks.

## 1.6.3

Fewer false alarms: advice to distrust injected text, `.gitignore` rules, and text
written in Russian or Ukrainian are no longer reported.

## 1.6.2

Same as 1.6.1.

## 1.6.1

- **Warnings now appear on their own.** The extension starts with VS Code.
  Before, it stayed off until you opened the PromptSonar panel or ran a
  command, so a risky file showed no warning.
- "Compress" no longer shows invented savings when LLMLingua is not installed;
  when it is, the result opens beside your file, which is not changed.
- "Open Playground" opens the web playground.

## 1.6.0

- Checks scripts (Python, JavaScript/TypeScript, shell) and skill instructions
  for credential theft, download-and-run, persistence, destructive commands
  and instructions that hide actions from you. Credential theft is CRITICAL
  only when the credential's value reaches the network call.
- Audits Claude Desktop's `claude_desktop_config.json` like other MCP configs.
- Fewer false alarms: quoted attack examples, made-up sample keys and author
  emails are lowered to MEDIUM.
- The editor checks one file at a time. Use
  `npx @promptsonar/cli audit-skills` to catch theft split across files.

## 1.1.0 - 2026-05-20
- Add PromptSonar v1.1.0 engine updates.
- Align Marketplace release with CLI/core MCP audit launch.
- Keep local-first scanning behavior with no external LLM calls.

## 0.1.0 – 2026-02-24
- Initial MVP: auto-detect embedded prompts
- OWASP LLM01 injection detection (DAN, ignore previous, unicode/base64 obfuscation)
- LLM02 PII leak detection
- VS Code live diagnostics + CLI + GitHub Action gating
