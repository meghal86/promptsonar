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
| PS-13 (part) | `allowed-tools: "*"` quoted in a guide's body was HIGH; now read from frontmatter only | this commit |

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

## Open (larger work, not started)

| Finding | Why it is open |
|---|---|
| PS-12, F6 | Bounded source-to-sink dataflow across statements and files (cross-file credential read + upload, aliases, helper calls). The biggest remaining detection gap; needs a design, not a regex. |
| PS-15, F20 | One shared per-artifact evaluator for CLI, Action, editors and web, with a golden parity suite. Today the closure and web paths were brought in line by hand. |
| PS-13 (rest) | Vendor installers piped to a shell stay HIGH (documented policy); archive-with-password wording without an execution instruction can still be CRITICAL. |
| PS-18, PS-19, F21 | Benchmark protocol: family-level de-duplication of MalSkills, hash commitments before scoring, pinned comparators and completion states, a hand-labelled precision sample. |
| F5 | Concealment and approval-bypass prose beyond the current languages (zh, ru, ja, ar). |
| PS-11 (CI), F19 | Pin CI actions to commit SHAs; compare the whole generated Action tree (including new files); release provenance. |
| PS-01 (trusted waivers) | Reviewed skills now get no waivers at all; a trusted, operator-supplied waiver file for pre-install scans is not implemented. |
| F22 | `analyzer.ts` and `cli.ts` are too large; split hook orchestration and report mapping out. |
