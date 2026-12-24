import * as path from 'path';
import { crossFileThreats, type CodeThreat } from './codeThreats';

/**
 * Shared per-artifact decisions that every surface (CLI, Action, closure,
 * dashboard, web link scanner) must make the same way. Each surface used to
 * keep its own copy, and the copies drifted.
 */

/** An MCP client configuration (JSON) the MCP auditor reads instead of the prompt rules. */
export function isRecognizedMcpConfig(filePath: string): boolean {
    const normalized = filePath.replace(/\\/g, '/').toLowerCase();
    return normalized.endsWith('/mcp.json')
        || normalized.endsWith('/.mcp.json')
        || normalized.endsWith('/claude_desktop_config.json')
        || normalized === 'mcp.json'
        || normalized === '.mcp.json'
        || normalized === 'claude_desktop_config.json';
}

/** Files that can run or carry code but cannot be checked as text: never report a skill holding one as clean. */
export const UNREADABLE_CODE_EXTENSIONS = new Set([
    // compiled or native
    '.pyc', '.pyo', '.so', '.dylib', '.dll', '.exe', '.node', '.wasm', '.jar', '.class', '.scpt', '.msi', '.pkg', '.dmg', '.deb', '.rpm',
    // archives
    '.zip', '.gz', '.tgz', '.tar', '.bz2', '.xz', '.7z', '.rar', '.whl', '.egg',
    // scripts in languages the scanner does not read
    '.rb', '.pl', '.php', '.lua', '.vbs', '.wsf', '.hta', '.applescript', '.fish', '.tcl', '.ahk',
    // Office files with macros
    '.docm', '.xlsm', '.pptm',
]);

/** Files the cross-file data-flow pass reads (Python, JS/TS, shell). */
export const CROSS_FILE_EXTENSIONS = new Set(['.py', '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.sh', '.bash', '.zsh']);

/**
 * Cross-file credential flows, checked within each skill (the nearest folder
 * holding a SKILL.md) or, outside skills, within the whole set. `files` may
 * include any file; only scripts are read. Returned `file` values are the
 * paths as given. `isSkillRoot` overrides how a skill folder is recognised
 * (default: a SKILL.md among the given paths).
 */
export function crossFileThreatsBySkill(
    files: Array<{ path: string; content: string }>,
    options: { root?: string; isSkillRoot?: (dir: string) => boolean } = {},
): Array<CodeThreat & { file: string }> {
    const normalize = (p: string) => p.replace(/\\/g, '/');
    const given = new Set(files.map(file => normalize(file.path)));
    const isSkillRoot = options.isSkillRoot || ((dir: string) => given.has(dir === '.' || dir === '' ? 'SKILL.md' : `${dir}/SKILL.md`));
    const root = options.root !== undefined ? normalize(options.root) : '';
    const skillRootOf = (filePath: string): string => {
        let dir = path.posix.dirname(normalize(filePath));
        for (;;) {
            if (root && !(dir === root || dir.startsWith(`${root}/`))) break;
            if (isSkillRoot(dir)) return dir;
            const parent = path.posix.dirname(dir);
            if (dir === root || parent === dir) break;
            dir = parent;
        }
        return root;
    };

    const groups = new Map<string, Array<{ path: string; content: string }>>();
    for (const file of files) {
        if (!CROSS_FILE_EXTENSIONS.has(path.extname(file.path).toLowerCase())) continue;
        const key = skillRootOf(file.path);
        groups.set(key, [...(groups.get(key) || []), file]);
    }
    const threats: Array<CodeThreat & { file: string }> = [];
    for (const [groupRoot, group] of groups) {
        if (group.length < 2) continue;
        // Paths relative to the skill folder, so messages name scripts/creds.py.
        const relativeOf = (p: string) => (groupRoot && groupRoot !== '.' ? path.posix.relative(groupRoot, normalize(p)) : normalize(p));
        const byRelative = new Map(group.map(file => [relativeOf(file.path), file.path]));
        for (const found of crossFileThreats(group.map(file => ({ path: relativeOf(file.path), content: file.content })))) {
            threats.push({ ...found, file: byRelative.get(found.file) || found.file });
        }
    }
    return threats;
}
