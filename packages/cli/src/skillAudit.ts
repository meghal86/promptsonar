import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as crypto from 'crypto';
import { UNREADABLE_CODE_EXTENSIONS } from '@promptsonar/core';
import { scanFiles, shebangExtension, SUPPORTED_EXTENSIONS, type ScanResult, type ScanSummary } from './scanner';

/**
 * Where agent harnesses load skills from. Each skill is a directory holding a
 * SKILL.md; plugin caches nest them a few levels down.
 */
export function defaultSkillRoots(home = os.homedir(), cwd = process.cwd()): string[] {
    return [
        path.join(home, '.claude', 'skills'),
        path.join(home, '.claude', 'plugins'),        // Claude Code plugins (marketplaces and cache)
        path.join(home, '.agents', 'skills'),         // Codex CLI, OpenCode
        path.join(home, '.codex', 'skills'),
        path.join(home, '.config', 'opencode', 'skills'),
        path.join(home, '.hermes', 'skills'),
        path.join(home, '.gemini', 'config', 'skills'),
        path.join(home, '.gemini', 'skills'),
        path.join(home, '.cursor', 'skills'),
        path.join(home, '.copilot', 'skills'),
        path.join(home, '.openclaw', 'skills'),
        path.join(home, '.openclaw', 'workspace', 'skills'),
        path.join(cwd, '.claude', 'skills'),
        path.join(cwd, '.agents', 'skills'),
    ];
}

const SKIP = new Set(['node_modules', '.git', '__pycache__', '.venv', 'venv', 'dist', 'build']);
const MAX_DEPTH = 8;

/** Skill directories (those holding a SKILL.md) under the given roots, deduplicated by real path. */
export function discoverSkillDirs(roots: string[]): string[] {
    const found = new Set<string>();
    // Symlinked folders can loop: each real directory is visited once.
    const visited = new Set<string>();
    const visit = (dir: string, depth: number) => {
        let real = dir;
        try { real = fs.realpathSync(dir); } catch { /* keep the given path */ }
        if (visited.has(real)) return;
        visited.add(real);
        let entries: fs.Dirent[];
        try {
            entries = fs.readdirSync(dir, { withFileTypes: true });
        } catch {
            return;
        }
        // Some installers link only the SKILL.md; the skill lives where it points.
        if (entries.some(entry => entry.isSymbolicLink() && entry.name === 'SKILL.md')) {
            try {
                found.add(path.dirname(fs.realpathSync(path.join(dir, 'SKILL.md'))));
                if (entries.some(entry => entry.isFile())) found.add(fs.realpathSync(dir));
            } catch { /* a dangling link loads nothing */ }
            return;
        }
        if (entries.some(entry => entry.isFile() && entry.name === 'SKILL.md')) {
            try {
                found.add(fs.realpathSync(dir));
            } catch {
                found.add(dir);
            }
            return;
        }
        if (depth >= MAX_DEPTH) return;
        for (const entry of entries) {
            if (SKIP.has(entry.name)) continue;
            const child = path.join(dir, entry.name);
            // Follow symlinked skill folders (a common install method), not symlinked files.
            let isDir = entry.isDirectory();
            if (entry.isSymbolicLink()) {
                try {
                    isDir = fs.statSync(child).isDirectory();
                } catch {
                    isDir = false;
                }
            }
            if (isDir) visit(child, depth + 1);
        }
    };
    for (const root of roots) {
        if (fs.existsSync(root)) visit(path.resolve(root), 0);
    }
    return Array.from(found).sort();
}

const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export type SkillVerdict = 'block' | 'review' | 'ok';

export interface SkillAuditFinding {
    rule_id: string;
    severity: string;
    file: string;
    line: number;
    message: string;
    severity_note?: string;
}

export interface SkillAuditResult {
    skill: string;
    path: string;
    verdict: SkillVerdict;
    worstSeverity: string;
    files: number;
    /** Files in the skill that were not scanned (too large, too many, unreadable). */
    skippedFiles?: number;
    /** Files that can run or hide code but cannot be read as text (compiled, archives, other languages). */
    unreadable?: string[];
    findings: SkillAuditFinding[];
}

const READABLE = new Set(SUPPORTED_EXTENSIONS);
// #!, ELF, MZ, Mach-O (both byte orders, universal), zip, gzip
const RUNNABLE_MAGIC = [/^2321/, /^7f454c46/, /^4d5a/, /^feedfac[ef]/, /^c[ef]faedfe/, /^cafebabe/, /^504b0304/, /^1f8b/];
// Documents that are zip files by design.
const ZIP_DOCUMENT = new Set(['.docx', '.xlsx', '.pptx', '.odt', '.ods', '.odp', '.epub', '.dotx', '.potx', '.xltx']);

/**
 * Files in a skill that can run or carry code but that the scanner cannot
 * read. Saying OK about them would be a guess. The content is checked too, so
 * renaming a program to notes.dat does not hide it.
 */
export function unreadableFiles(skillDir: string): string[] {
    const found: string[] = [];
    const visit = (dir: string, depth: number) => {
        let entries: fs.Dirent[];
        try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
        for (const entry of entries) {
            if (found.length >= 50) return;
            const full = path.join(dir, entry.name);
            const relative = path.relative(skillDir, full);
            if (entry.isDirectory()) {
                if (entry.name === '.git') continue;
                // Installed dependencies are not scanned; a skill that ships them must say so.
                if (entry.name === 'node_modules' || depth >= MAX_DEPTH) found.push(`${relative}/`);
                else visit(full, depth + 1);
                continue;
            }
            if (!entry.isFile()) continue;
            const ext = path.extname(entry.name).toLowerCase();
            if (READABLE.has(ext)) continue;
            if (UNREADABLE_CODE_EXTENSIONS.has(ext)) { found.push(relative); continue; }
            try {
                const handle = fs.openSync(full, 'r');
                const buffer = Buffer.alloc(128);
                let head: Buffer;
                try { head = buffer.subarray(0, fs.readSync(handle, buffer, 0, 128, 0)); } finally { fs.closeSync(handle); }
                if (!ext && shebangExtension(head.toString('utf-8'))) continue;
                const magic = head.subarray(0, 4).toString('hex');
                if (RUNNABLE_MAGIC.some(pattern => pattern.test(magic)) && !(ZIP_DOCUMENT.has(ext) && magic === '504b0304')) found.push(relative);
            } catch { found.push(relative); }
        }
    };
    visit(skillDir, 0);
    return found.sort();
}

/**
 * Rules that describe what a skill can do, or a leak that hurts its author,
 * rather than harm to whoever installs it. They stay in the findings but do not
 * decide the verdict: on 100 real malicious skills no detection depended on
 * them, while they caused about half the flags on 1,010 normal ones.
 */
const INFORMATIONAL_RULES = new Set([
    'sec_privileged_sink_access', 'sec_workflow_escalation', 'sec_mcp_tool_poisoning', 'sec_unbounded_access',
    'sec_rag_injection', 'sec_owasp_llm02_pii', 'ethics_manipulation',
]);

/** One skill's verdict: CRITICAL blocks, HIGH needs review, anything less is OK. */
export function summarizeSkill(skillDir: string, results: ScanResult[], summary?: ScanSummary, unreadable: string[] = []): SkillAuditResult {
    const findings: SkillAuditFinding[] = results.flatMap(result => result.findings
        .filter(finding => !finding.waived)
        .map(finding => ({
            rule_id: finding.rule_id,
            // A skill's own folder layout (examples/, tests/, docs/) must not lower
            // its verdict: use the rule's severity, not the location-adjusted one.
            severity: String(finding.original_severity || finding.severity).toLowerCase(),
            file: path.relative(skillDir, result.filePath) || path.basename(result.filePath),
            line: finding.line,
            message: finding.message,
            ...(finding.severity_note ? { severity_note: finding.severity_note } : {}),
        })))
        .filter((finding, index, all) => all.findIndex(other => other.rule_id === finding.rule_id && other.file === finding.file && other.line === finding.line) === index)
        .sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0));
    const decisive = findings.filter(finding => !INFORMATIONAL_RULES.has(finding.rule_id));
    const worstSeverity = decisive[0]?.severity || (findings.length ? 'medium' : 'none');
    const skippedFiles = summary?.files_skipped || 0;
    // Files that were not read cannot be vouched for: at least REVIEW.
    const verdict: SkillVerdict = worstSeverity === 'critical' ? 'block' : worstSeverity === 'high' || skippedFiles > 0 || unreadable.length > 0 ? 'review' : 'ok';
    return { skill: path.basename(skillDir), path: skillDir, verdict, worstSeverity, files: summary?.files_scanned ?? results.length, ...(skippedFiles ? { skippedFiles } : {}), ...(unreadable.length ? { unreadable } : {}), findings };
}

/** Scan one skill as untrusted content (its own ignore files and comments do not apply). */
export async function auditSkill(skillDir: string): Promise<SkillAuditResult> {
    const summary = {} as ScanSummary;
    const results = await scanFiles(skillDir, { untrusted: true, summaryOut: summary });
    return summarizeSkill(skillDir, results, summary, unreadableFiles(skillDir));
}

function listFiles(files: string[]): string {
    return files.slice(0, 3).join(', ') + (files.length > 3 ? ` and ${files.length - 3} more` : '');
}

const LABEL: Record<SkillVerdict, string> = { block: 'BLOCK ', review: 'REVIEW', ok: 'OK    ' };

/** Plain-text report: one line per skill, the worst findings under the risky ones. */
export function formatSkillAudit(results: SkillAuditResult[], color: (verdict: SkillVerdict, text: string) => string = (_, text) => text): string {
    if (results.length === 0) return 'No agent skills found.';
    const order: Record<SkillVerdict, number> = { block: 0, review: 1, ok: 2 };
    const lines: string[] = [];
    for (const result of [...results].sort((a, b) => order[a.verdict] - order[b.verdict] || a.skill.localeCompare(b.skill))) {
        lines.push(`${color(result.verdict, LABEL[result.verdict])}  ${result.skill}  ${result.path}`);
        if (result.verdict === 'ok') continue;
        if (result.skippedFiles) lines.push(`          ${result.skippedFiles} file(s) were not scanned (too large or too many); review them by hand.`);
        if (result.unreadable) lines.push(`          Cannot read ${listFiles(result.unreadable)}: compiled, archived or in another language. Review by hand.`);
        for (const finding of result.findings.filter(f => RANK[f.severity] >= 3 && !INFORMATIONAL_RULES.has(f.rule_id)).slice(0, 3)) {
            lines.push(`          ${finding.severity.toUpperCase()} ${finding.rule_id}  ${finding.file}:${finding.line}  ${finding.message}`);
        }
    }
    const count = (verdict: SkillVerdict) => results.filter(r => r.verdict === verdict).length;
    lines.push('', `${results.length} skills: ${count('block')} to block, ${count('review')} to review, ${count('ok')} OK.`);
    if (count('block') + count('review') > 0) {
        lines.push('Read a flagged skill before you let an agent load it: `promptsonar scan <skill folder>` shows every finding.');
    }
    return lines.join('\n');
}

/** The `name:` in a SKILL.md's frontmatter, if any. */
function frontmatterName(skillDir: string): string | undefined {
    try {
        const head = fs.readFileSync(path.join(skillDir, 'SKILL.md'), 'utf-8').slice(0, 2000);
        return /^---[\s\S]*?^name:\s*["']?([^"'\n]+?)["']?\s*$/m.exec(head)?.[1];
    } catch {
        return undefined;
    }
}

/**
 * Skill folders for a name from the Skill tool ("hello" or "plugin:hello"),
 * found by folder name or frontmatter name; a plugin prefix narrows to that plugin.
 */
export function resolveSkillDirs(skill: string, roots: string[]): string[] {
    const parts = skill.split(':');
    const name = parts[parts.length - 1];
    const plugin = parts.length > 1 ? parts[0] : undefined;
    const matches = discoverSkillDirs(roots).filter(dir => path.basename(dir) === name || frontmatterName(dir) === name);
    const inPlugin = plugin ? matches.filter(dir => dir.split(path.sep).includes(plugin)) : [];
    return inPlugin.length ? inPlugin : matches;
}

/**
 * A SHA-256 over every file's path and content (node_modules and .git
 * excepted): any change to what the scanner reads changes it. Size and
 * modification time are not enough, since both can be preserved by an edit.
 */
export function skillFingerprint(skillDir: string): string {
    const hash = crypto.createHash('sha256');
    const visit = (dir: string, depth: number) => {
        let entries: fs.Dirent[];
        try {
            entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
        } catch {
            return;
        }
        for (const entry of entries) {
            if (entry.name === 'node_modules' || entry.name === '.git') continue;
            const child = path.join(dir, entry.name);
            if (entry.isDirectory() && depth < MAX_DEPTH) visit(child, depth + 1);
            else if (entry.isFile()) {
                hash.update(path.relative(skillDir, child)).update('\0');
                try { hash.update(fs.readFileSync(child)); } catch { hash.update('unreadable'); }
                hash.update('\0');
            }
        }
    };
    visit(skillDir, 0);
    return hash.digest('hex');
}

export type GuardMode = 'ask' | 'deny' | 'off';

export interface GuardDecision {
    hookSpecificOutput: { hookEventName: 'PreToolUse'; permissionDecision: 'ask' | 'deny'; permissionDecisionReason: string };
}

/** The hook's answer for scanned skills: only a critical finding stops the call. */
export function guardDecision(results: SkillAuditResult[], mode: GuardMode): GuardDecision | undefined {
    const blocked = results.filter(result => result.verdict === 'block');
    if (mode === 'off') return undefined;
    if (blocked.length === 0) {
        // Nothing bad was found, but part of the skill was never looked at.
        const partial = results.filter(result => result.unreadable?.length || result.skippedFiles);
        if (partial.length === 0) return undefined;
        const reason = partial.map(result => `PromptSonar could not check all of skill "${result.skill}" (${result.path}): ${[
            result.unreadable?.length ? `it cannot read ${listFiles(result.unreadable)}` : '',
            result.skippedFiles ? `${result.skippedFiles} file(s) are too large or too many` : '',
        ].filter(Boolean).join('; ')}. Load it only if you trust where it came from.`).join('\n');
        return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reason } };
    }
    const lines = blocked.flatMap(result => [
        result.worstSeverity === 'unknown'
            ? `PromptSonar could not finish checking skill "${result.skill}" (${result.path}):`
            : `PromptSonar found critical issues in skill "${result.skill}" (${result.path}):`,
        ...result.findings.filter(f => f.severity === 'critical' && !INFORMATIONAL_RULES.has(f.rule_id)).slice(0, 3).map(f => `- ${f.rule_id} ${f.file}:${f.line}: ${f.message}`),
    ]);
    lines.push(mode === 'deny'
        ? 'The skill was not loaded. Review it with `promptsonar scan <skill folder>`.'
        : 'Load it only if you trust this skill. Review it with `promptsonar scan <skill folder>`.');
    return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: mode, permissionDecisionReason: lines.join('\n') } };
}

type CacheEntry = { fingerprint: string; result: SkillAuditResult };

/** Cached guard results; anything that is not a well-formed entry is ignored. */
export function readGuardCache(file: string): Record<string, CacheEntry> {
    try {
        const parsed = JSON.parse(fs.readFileSync(file, 'utf-8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
        const valid: Record<string, CacheEntry> = {};
        for (const [dir, entry] of Object.entries(parsed as Record<string, any>)) {
            const result = entry?.result;
            if (typeof entry?.fingerprint === 'string'
                && result && ['block', 'review', 'ok'].includes(result.verdict)
                && typeof result.skill === 'string' && typeof result.path === 'string'
                && Array.isArray(result.findings)) valid[dir] = entry as CacheEntry;
        }
        return valid;
    } catch {
        return {};
    }
}

/** Write the cache atomically (temp file + rename), readable only by the user. */
export function writeGuardCache(file: string, cache: Record<string, CacheEntry>): void {
    try {
        fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
        const temp = `${file}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(temp, JSON.stringify(cache), { encoding: 'utf-8', mode: 0o600 });
        fs.renameSync(temp, file);
    } catch {
        /* the cache is optional */
    }
}

/** A result for a skill that could not be checked in time: never OK. */
export function unfinishedResult(skillDir: string, reason: string): SkillAuditResult {
    return { skill: path.basename(skillDir), path: skillDir, verdict: 'block', worstSeverity: 'unknown', files: 0, findings: [{ rule_id: 'guard_incomplete', severity: 'critical', file: '', line: 0, message: reason }] };
}
