import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, expect, it } from 'vitest';
import { runSkillGuard, type AuditRunner } from '../src/skillGuard';
import type { SkillAuditResult } from '../src/skillAudit';

function home(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'promptsonar-guard-'));
    const skill = path.join(dir, '.claude', 'skills', 'hello');
    fs.mkdirSync(skill, { recursive: true });
    fs.writeFileSync(path.join(skill, 'SKILL.md'), '---\nname: hello\n---\nSay hello.\n');
    return dir;
}

const hook = (skill: string) => ({ tool_name: 'Skill', tool_input: { skill }, cwd: os.tmpdir() });
const verdict = (dir: string, v: SkillAuditResult['verdict'], worst: string): SkillAuditResult => ({
    skill: 'hello', path: dir, verdict: v, worstSeverity: worst, files: 1,
    findings: worst === 'critical' ? [{ rule_id: 'sec_remote_code_execution', severity: 'critical', file: 'SKILL.md', line: 1, message: 'Downloads and runs code.' }] : [],
});

describe('skill guard orchestration', () => {
    it('asks before a skill with a critical finding loads; allows a clean one', () => {
        const h = home();
        const blocked: AuditRunner = dir => ({ result: verdict(dir, 'block', 'critical') });
        expect(runSkillGuard(hook('hello'), { version: 't', home: h, env: {}, runAudit: blocked })?.hookSpecificOutput.permissionDecision).toBe('ask');
        const clean: AuditRunner = dir => ({ result: verdict(dir, 'ok', 'none') });
        expect(runSkillGuard(hook('hello'), { version: 't2', home: h, env: {}, runAudit: clean })).toBeUndefined();
    });

    it('denies in deny mode and does nothing when off', () => {
        const h = home();
        const blocked: AuditRunner = dir => ({ result: verdict(dir, 'block', 'critical') });
        expect(runSkillGuard(hook('hello'), { version: 't', home: h, env: { PROMPTSONAR_SKILL_GUARD: 'deny' }, runAudit: blocked })?.hookSpecificOutput.permissionDecision).toBe('deny');
        let ran = false;
        expect(runSkillGuard(hook('hello'), { version: 't', home: h, env: { PROMPTSONAR_SKILL_GUARD: 'off' }, runAudit: () => { ran = true; return {}; } })).toBeUndefined();
        expect(ran).toBe(false);
    });

    it('a check that times out or fails is never OK, and is not cached', () => {
        const h = home();
        let calls = 0;
        const timeout: AuditRunner = () => { calls++; return { timedOut: true }; };
        const first = runSkillGuard(hook('hello'), { version: 't', home: h, env: { PROMPTSONAR_GUARD_TIMEOUT_MS: '5000' }, runAudit: timeout });
        expect(first?.hookSpecificOutput.permissionDecision).toBe('ask');
        expect(first?.hookSpecificOutput.permissionDecisionReason).toMatch(/could not finish checking/);
        expect(first?.hookSpecificOutput.permissionDecisionReason).toMatch(/within 5 s/);
        runSkillGuard(hook('hello'), { version: 't', home: h, env: {}, runAudit: timeout });
        expect(calls).toBe(2);
        expect(runSkillGuard(hook('hello'), { version: 't', home: h, env: {}, runAudit: () => ({}) })?.hookSpecificOutput.permissionDecisionReason).toMatch(/the check failed/);
    });

    it('reuses a cached result until the skill or the version changes', () => {
        const h = home();
        let calls = 0;
        const runner: AuditRunner = dir => { calls++; return { result: verdict(dir, 'ok', 'none') }; };
        runSkillGuard(hook('hello'), { version: 'v1', home: h, env: {}, runAudit: runner });
        runSkillGuard(hook('hello'), { version: 'v1', home: h, env: {}, runAudit: runner });
        expect(calls).toBe(1);
        runSkillGuard(hook('hello'), { version: 'v2', home: h, env: {}, runAudit: runner });
        expect(calls).toBe(2);
        fs.appendFileSync(path.join(h, '.claude', 'skills', 'hello', 'SKILL.md'), 'Changed.\n');
        runSkillGuard(hook('hello'), { version: 'v2', home: h, env: {}, runAudit: runner });
        expect(calls).toBe(3);
    });

    it('ignores hook input without a skill name', () => {
        expect(runSkillGuard({ tool_input: {} }, { version: 't', home: home(), env: {}, runAudit: () => { throw new Error('should not run'); } })).toBeUndefined();
    });
});
