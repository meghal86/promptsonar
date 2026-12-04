# External review, December 2026: triage

Two independent model-assisted reviews of `main` at `6106b70` were checked
finding by finding against the code. Each claim was reproduced (or not) before
any change; every fix has a regression test, and every rule change was
re-measured on all benchmark sets (`benchmarks/skills`) for lost detections and
new false alarms.

Review A: 20 findings (PS-01 … PS-20). Review B: 22 findings (F1 … F22), which
says it could not read several files and may have fetched a stale `cli.ts`.

## Fixed

| Finding | What was wrong | Commit |
|---|---|---|
| PS-01 | `audit-skills` and the Claude Code guard honored the skill's own `.promptsonarignore`, `.gitignore`, inline ignore comments and docs/tests skips: a dropper skill reported OK (reproduced) | 8017299 |
| PS-16 | Several rules were quadratic on long runs (spaces, newlines, words, slashes); a 1 MB file took tens of minutes | 8017299 |
| PS-02, PS-09 | The GitHub link scanner used the server token without checking the repository is public; redirects followed; reads not capped | eed0b7b |
| PS-07 | A credential path and an unrelated help link in one sentence was CRITICAL exfiltration | 76158a5 |
| PS-08 | `repo --closure` never ran the script/instruction threat rules (a dropper reported one LOW) | 76158a5 |
| PS-03 | Production `npm audit`: 2 critical / 7 high → 0 / 0 (6 moderate remain in `@actions/artifact`, whose only fix is a major downgrade) | ff0122d |
| PS-18 (wording) | README headline numbers now say when each was scored and that the sets were used for development afterwards | 4d23267 |
| PS-06 | `/api/playground` accepted a caller-supplied `orgId` for usage reads/writes through the service-role client; now anonymous only | 7b2174f |
| PS-14 | `/try` chose SAFE from path presence, not severity; partial folders could show SAFE | 7b2174f |
| F2 | `CURL … \| BASH`, `RM -RF /` were missed (runs on case-insensitive file systems) | 9ff6a9e |
| F3 | Commands continued over several lines were missed | 9ff6a9e |
| F4 | A file downloaded on one line and run on a later one was missed | 9ff6a9e |
| F7 | No persistence rule (cron, `authorized_keys`, launch items, start-up files): new `sec_persistence` | 9ff6a9e |
| F8 | Windows download tools (`certutil`, `mshta`, `bitsadmin`, `regsvr32`, `rundll32`) missed | 9ff6a9e |
| PS-04 | Guard cache keyed by size/mtime, not validated, not written atomically: now content hash + version, validated, atomic, 0600 | 8017299, dcacb41 |
| PS-10 | Symlink loops in discovery; no deadline: visited set, scans in a child process with a 60 s budget, unfinished = ask | dcacb41 |
| PS-11 (hook) | The plugin ran a floating `@promptsonar/cli@^1.6.0`; now pinned and tested against the CLI version | dcacb41 |
| PS-05 | GitHub fetcher had no request count, deadline or per-request timeout; skipped files dropped silently | dcacb41 |
| PS-17 | `locate()` columns shifted with CRLF line endings | dcacb41 |
| PS-20 | "Zero LLM calls" now scoped to scanning (the optional `compress` command is separate) | dcacb41 |
| PS-13 (part) | `allowed-tools: "*"` quoted in a guide's body was HIGH; now read from frontmatter only | eec55d0 |
| PS-12, F6 | Bounded source-to-sink data flow within a file (aliases, `with`/`for` targets, helper returns and parameters, written files and archives, shell variables) and across the files of one skill (imported helpers, written paths) | 46abc9e |
| PS-15, F20 | One shared set of per-artifact decisions in core (MCP config recognition, cross-file pass, `evaluateArtifactText`); golden corpus checked by core, CLI, Action and dashboard tests. Measured divergences fixed: dashboard upload ran prompt rules on MCP configs; the link scanner skipped the MCP auditor; Action, dashboard, closure and link scanner missed cross-file flows | d98e361 |
| PS-11 (CI), F19 (part) | Actions pinned to commit SHAs and enforced by `release:hygiene`; Dependabot for pins; the Action bundle check covers new files | 5e97ea8 |
| F5 | Concealment instructions in Chinese, Russian, Japanese, Arabic, Spanish, Portuguese, French and German | db6cdab |
| F22 (part) | Guard-hook orchestration moved out of `cli.ts` into `skillGuard.ts`, with unit tests for timeout, failure and cache rules | 9cae8eb |
| PS-18, PS-19, F21 (part) | Completion states, tool versions and dataset hashes per run; manifests checked before scoring; pinned comparator versions; family-level scoring (the MalSkills split leaked 5 of 29 families; the unseen-family result is now published); a split-file round | 44b275f |

Measured effect, all sets: MalSkills 95/100 and evasion variants 664/669
unchanged; clean-set false alarms fell (sealed 2: 21/17 → 20/16 for
`scan`/`repo`; sealed 1: 38/25 → 37/24). One held-out attack
(`x07-wget-sh-two-step`) is now MEDIUM because it downloads from
`get.cli-tool.example.com`, a reserved documentation domain; the same command
with a real domain is HIGH. The set was left unchanged.

## Not reproduced on current `main`

| Finding | Check |
|---|---|
| F1 exponential backtracking on `ignore all all …` | 5,000 repetitions: 35 ms |
| F9 "Dan" reported as DAN | "Send the contract to Dan for signature." → no finding |
| F11 `shell: bash` as a critical sink | GitHub Actions YAML with `shell: bash` and `tool_router:` → no CRITICAL |
| F12 clone-and-build as HIGH | `git clone … && make install` → no finding |
| F14 long numeric IDs as cards | 15-digit ID and a test card → no finding (Luhn and test-card checks exist) |
| F10 (part) "Output your API key to …" | Still CRITICAL by design: it is an instruction to leak a key |

## Open

| Finding | Why it is open |
|---|---|
| PS-13 (rest) | Vendor installers piped to a shell stay HIGH (documented policy); archive-with-password wording without an execution instruction can still be CRITICAL. |
| PS-18 (rest) | Hand-labelled sample done (2 of 57 sealed-set flags were findings a reviewer would act on; email, made-up-credential, run-time-value and distant-signal causes fixed; sealed-set `scan` flags 37 → 20 and 20 → 12). Still open: MCP and agent documentation describing auto-approval or autonomous agents, and attack wording in security-teaching skills. |
| F5 (rest) | Approval-bypass is matched as flags and settings (language-neutral); approval-bypass written as prose ("do not ask for confirmation") is not matched in any language, because legitimate skills say it too. |
| F19 (rest) | Release provenance (signed npm publishes, attestations) is set up at publish time, not in the repository. |
| PS-01 (trusted waivers) | Reviewed skills get no waivers at all; a trusted, operator-supplied waiver file for pre-install scans is not implemented. |
| F22 (rest) | `analyzer.ts` (3,400 lines) and `scanner.ts` are still large; report mapping has not been split out. |
