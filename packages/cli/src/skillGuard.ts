import * as os from 'os';
import * as path from 'path';
import { spawnSync } from 'child_process';
import {
    defaultSkillRoots,
    guardDecision,
    readGuardCache,
    resolveSkillDirs,
    skillFingerprint,
    unfinishedResult,
    writeGuardCache,
    type GuardDecision,
    type GuardMode,
    type SkillAuditResult,
} from './skillAudit';

/** The outcome of one audit run: the parsed result, or why there is none. */
export type AuditRun = { result?: SkillAuditResult; timedOut?: boolean };

/** Scans one skill folder within a time budget (in production: a child process). */
export type AuditRunner = (skillDir: string, budgetMs: number) => AuditRun;

export interface SkillGuardOptions {
    /** PromptSonar's version: a new version re-checks every skill. */
    version: string;
    env?: NodeJS.ProcessEnv;
    home?: string;
    cwd?: string;
    cacheFile?: string;
    runAudit?: AuditRunner;
}

/** Runs `promptsonar audit-skills <dir> --json` in a child process so a slow scan can be stopped. */
export function childProcessAuditRunner(cliPath: string = process.argv[1]): AuditRunner {
    return (skillDir, budgetMs) => {
        const child = spawnSync(process.execPath, [cliPath, 'audit-skills', skillDir, '--json', '--fail-on', 'none'], { encoding: 'utf-8', timeout: budgetMs, maxBuffer: 32 * 1024 * 1024 });
        if (child.error) return { timedOut: true };
        if (child.status !== 0) return {};
        try {
            return { result: JSON.parse(child.stdout).skills?.[0] };
        } catch {
            return {};
        }
    };
}

/**
 * The Claude Code PreToolUse hook for the Skill tool: find the named skill,
 * check it (from the cache when its content and PromptSonar's version are
 * unchanged), and return the hook's answer, or undefined to let it load.
 * A check that does not finish is never OK: padding a skill must not get it
 * through, so the user is asked instead.
 */
export function runSkillGuard(hookInput: any, options: SkillGuardOptions): GuardDecision | undefined {
    const env = options.env || process.env;
    const skill = hookInput?.tool_input?.skill ?? hookInput?.tool_input?.name;
    const mode = (env.PROMPTSONAR_SKILL_GUARD || 'ask').toLowerCase() as GuardMode;
    if (typeof skill !== 'string' || !skill || mode === 'off') return undefined;

    const home = options.home || os.homedir();
    const dirs = resolveSkillDirs(skill, defaultSkillRoots(home, hookInput?.cwd || options.cwd || process.cwd()));
    const cacheFile = options.cacheFile || path.join(home, '.cache', 'promptsonar', 'skill-guard.json');
    const cache = readGuardCache(cacheFile);
    const runAudit = options.runAudit || childProcessAuditRunner();
    // The hook times out at 90 s; each scan gets a 60 s budget.
    const budgetMs = Number(env.PROMPTSONAR_GUARD_TIMEOUT_MS) || 60_000;

    const results: SkillAuditResult[] = [];
    for (const dir of dirs) {
        const fingerprint = `${options.version}:${skillFingerprint(dir)}`;
        const cached = cache[dir];
        if (cached?.fingerprint === fingerprint) {
            results.push(cached.result);
            continue;
        }
        const run = runAudit(dir, budgetMs);
        if (run.result) {
            cache[dir] = { fingerprint, result: run.result };
            results.push(run.result);
        } else {
            results.push(unfinishedResult(dir, run.timedOut ? `the check did not finish within ${Math.round(budgetMs / 1000)} s` : 'the check failed'));
        }
    }
    writeGuardCache(cacheFile, cache);
    return guardDecision(results, mode === 'deny' ? 'deny' : 'ask');
}
