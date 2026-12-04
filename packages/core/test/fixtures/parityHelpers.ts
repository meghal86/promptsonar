import * as fs from 'fs';
import * as path from 'path';

/**
 * The golden corpus every surface must judge the same way. The core, CLI,
 * Action and dashboard test suites each run their own scanner on it and
 * compare with parity.expected.json.
 */
export const PARITY_ROOT = path.join(__dirname, 'parity');

export function parityExpected(): Record<string, string[]> {
    const expected = JSON.parse(fs.readFileSync(path.join(__dirname, 'parity.expected.json'), 'utf-8'));
    delete expected._comment;
    return expected;
}

/** Every corpus file, paths relative to the corpus root with forward slashes. */
export function parityCorpus(): Array<{ path: string; content: string }> {
    const files: Array<{ path: string; content: string }> = [];
    const walk = (dir: string) => {
        for (const name of fs.readdirSync(dir)) {
            const full = path.join(dir, name);
            if (fs.statSync(full).isDirectory()) walk(full);
            else files.push({ path: path.relative(PARITY_ROOT, full).split(path.sep).join('/'), content: fs.readFileSync(full, 'utf-8') });
        }
    };
    walk(PARITY_ROOT);
    return files.sort((a, b) => a.path.localeCompare(b.path));
}

/** HIGH and CRITICAL security findings (rule severity) per file, in the golden format. */
export function paritySummary(entries: Array<{ file: string; rule_id: string; severity: string }>): Record<string, string[]> {
    const out: Record<string, Set<string>> = {};
    for (const { file, rule_id, severity } of entries) {
        const level = String(severity).toLowerCase();
        if (!/^(?:sec_|MCP-)/.test(rule_id) || (level !== 'critical' && level !== 'high')) continue;
        (out[file] ||= new Set()).add(`${rule_id}:${level}`);
    }
    return Object.fromEntries(Object.entries(out).sort(([a], [b]) => a.localeCompare(b)).map(([file, set]) => [file, [...set].sort()]));
}
