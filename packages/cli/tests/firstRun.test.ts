import { describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

// What a new user sees, on the built CLI: nothing may be silent, and a scan of
// nothing (or a mistyped path) must never look like a pass.
const CLI = path.resolve(__dirname, '..', 'dist', 'cli.js');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ps-first-run-'));
fs.mkdirSync(path.join(dir, 'empty'));
fs.mkdirSync(path.join(dir, 'clean'));
fs.writeFileSync(path.join(dir, 'clean', 'a.prompt'), 'You are a helpful assistant.\n');
const run = (...args: string[]) => {
    const result = spawnSync(process.execPath, [CLI, ...args], { cwd: dir, encoding: 'utf-8', env: { ...process.env, FORCE_COLOR: '0' } });
    return { code: result.status, out: result.stdout, err: result.stderr };
};

describe.skipIf(!fs.existsSync(CLI))('first run', () => {
    it('a clean scan says what it checked', () => {
        const result = run('scan', 'clean');
        expect(result.code).toBe(0);
        expect(result.out).toContain('No issues found in 1 file.');
    }, 30_000);

    it('an empty folder is "nothing to check", not clean or trusted', () => {
        const scan = run('scan', 'empty');
        expect(scan.out).toContain('Nothing to check');
        expect(scan.out).not.toContain('No issues found');
        const repo = run('repo', 'empty');
        expect(repo.out).toContain('Nothing to check');
        expect(repo.out).not.toMatch(/Trusted/);
    }, 30_000);

    it('X-ray: global is the whole computer, project and local are only this folder', () => {
        const skill = (folder: string, name: string) => {
            fs.mkdirSync(path.join(dir, folder, name), { recursive: true });
            fs.writeFileSync(path.join(dir, folder, name, 'SKILL.md'), `---\nname: ${name}\ndescription: d\n---\n\nText of ${name}.\n`);
        };
        skill('xhome/.claude/skills', 'mine');
        skill('app/.claude/skills', 'local-one');
        const home = path.join(dir, 'xhome');
        const count = (...args: string[]) => {
            const result = spawnSync(process.execPath, [CLI, 'xray', ...args, '--json'], { cwd: path.join(dir, 'app'), encoding: 'utf-8', env: { ...process.env, HOME: home, USERPROFILE: home } });
            return JSON.parse(result.stdout).numbers.skills;
        };
        expect([count(), count('global'), count('project'), count('local'), count('.')]).toEqual([2, 2, 1, 1, 1]);
    }, 30_000);

    it('a mistyped path fails with a readable message, including audit-skills', () => {
        for (const command of ['scan', 'repo', 'map', 'sbom', 'audit-skills']) {
            const result = run(command, 'nope');
            expect([command, result.code]).toEqual([command, 1]);
            expect(result.err).toContain('path not found: nope');
            expect(result.err).not.toContain('ENOENT');
        }
    }, 60_000);

    it('scan defaults to the current folder, and JSON stays JSON when clean', () => {
        expect(run('scan').out).toContain('No issues found');
        expect(JSON.parse(run('scan', 'clean', '--json').out)).toEqual([]);
    }, 30_000);

    it('compress never writes a made-up result', () => {
        const file = path.join(dir, 'clean', 'a.prompt');
        const before = fs.readFileSync(file, 'utf-8');
        // No python3 on PATH: LLMLingua cannot run.
        const result = spawnSync(process.execPath, [CLI, 'compress', file, '--write'], { encoding: 'utf-8', env: { ...process.env, PATH: path.join(dir, 'empty') } });
        expect(result.status).toBe(1);
        expect(result.stderr).toContain('LLMLingua is not available');
        expect(result.stdout).not.toMatch(/Completed|SIMULATION/);
        expect(fs.readFileSync(file, 'utf-8')).toBe(before);
    }, 30_000);
});
