import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as crypto from 'crypto';
import chalk from 'chalk';
import { auditDiscoveredMcpConfigs, bookComparison, encodeXray, readingTime, xrayType, type XrayNumbers } from '@promptsonar/core';
import { auditSkill, defaultSkillRoots, discoverSkillDirs } from './skillAudit';

const SITE = 'https://promptsonar.vercel.app';
const CODE = /\.(py|js|mjs|cjs|jsx|ts|tsx|sh|bash|zsh|ps1|psm1|bat|cmd|rb|pl|php|go|rs|r|jl)$/i;
const PROSE = /\.(md|mdx|txt)$/i;
const SHELL_BLOCK = /^[ \t]*(?:```|~~~)[ \t]*(?:bash|sh|shell|zsh|console)\b|!`[^`]+`/im;
const SHELL_TOOL = /^allowed-tools:[^\n]*\bBash\b|^allowed-tools:\s*\n(?:\s*-[^\n]*\n)*?\s*-\s*["']?Bash\b/m;
const ONLINE = /\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\s|\b(?:requests|httpx|aiohttp)\.(?:get|post|put|request|Client|AsyncClient|ClientSession)\b|\burllib\.request\b|\bfetch\(\s*["'`]https?:|\baxios\b|\bWebFetch\b|\bWebSearch\b/;
const KEYS = /\b[A-Z][A-Z0-9]*_(?:API_KEY|TOKEN|SECRET|SECRET_KEY|ACCESS_KEY|PASSWORD)\b|\bapi[ _-]?keys?\b|\bpasswords?\b|~\/\.(?:ssh|aws|npmrc|netrc)\b|\baccess tokens?\b/i;
const SKIP_DIRS = new Set(['node_modules', '.git', '__pycache__', '.venv', 'venv']);

export interface XrayResult {
    numbers: XrayNumbers;
    shareUrl: string;
    /** Local only, never part of the link: where the skills are, and which is longest. */
    sources: Array<{ folder: string; skills: number }>;
    /** The one folder that was asked for; undefined when it is everything on this computer. */
    onlyFolder?: string;
    longest?: { name: string; words: number };
    toCheck: Array<{ name: string; path: string; verdict: 'block' | 'review' }>;
    runsWithoutAsking: boolean;
}

/**
 * Which plugin folders count. Claude Code keeps every plugin on offer under
 * marketplaces/, and old versions of installed ones under cache/; its
 * installed_plugins.json says which copy is in use.
 */
export function installedOnly(home: string): (dir: string) => boolean {
    const active: string[] = [];
    try {
        const file = JSON.parse(fs.readFileSync(path.join(home, '.claude', 'plugins', 'installed_plugins.json'), 'utf-8'));
        for (const entry of Object.values(file.plugins || {}).flat() as Array<{ installPath?: unknown }>) {
            if (typeof entry?.installPath !== 'string') continue;
            try { active.push(fs.realpathSync(entry.installPath)); } catch { /* removed since */ }
        }
    } catch { /* no such file: count what is in the cache */ }
    return dir => {
        const unix = dir.split(path.sep).join('/');
        if (active.some(root => dir === root || dir.startsWith(root + path.sep))) return true;
        return !unix.includes('/plugins/marketplaces/') && !(active.length > 0 && unix.includes('/plugins/cache/'));
    };
}

const DOC_LINK = /[\w@.~${}<>*/-]*\.(?:mdx?|txt)\b/gi;
const NOT_INSTRUCTIONS = /^(?:changelog|license|licence|contributing|code_of_conduct|security|authors|notice)\b/i;

/**
 * The text files a skill sends the agent to: SKILL.md, what it names, and what
 * those name in their own folder (a reference that continues in the next). A skill folder can be a whole project (docs, tests, changelog);
 * none of that is instructions unless the skill points at it. Counts low rather
 * than high: "see the docs folder" adds nothing.
 */
function instructionFiles(dir: string, prose: Map<string, string>): string[] {
    const reached = new Set<string>(['SKILL.md']);
    for (const file of reached) {
        const here = path.posix.dirname(file);
        for (const [mention] of (prose.get(file) || '').matchAll(DOC_LINK)) {
            const near = (rel: string) => file === 'SKILL.md' || (here !== '.' && path.posix.dirname(rel) === here);
            const add = (rel: string) => { if (near(rel) && prose.has(rel) && !NOT_INSTRUCTIONS.test(path.posix.basename(rel))) reached.add(rel); };
            // references/*.md, references/<topic>.md: every file in that folder.
            if (/[*<{]/.test(path.posix.basename(mention))) {
                const folder = path.posix.normalize(path.posix.dirname(mention));
                if (folder !== '.') for (const rel of prose.keys()) if ([folder, path.posix.join(here, folder)].includes(path.posix.dirname(rel))) add(rel);
                continue;
            }
            add(path.posix.normalize(mention));
            add(path.posix.join(here, mention));
            // ~/.claude/skills/<this skill>/references/a.md or ${CLAUDE_SKILL_DIR}/a.md
            const own = mention.split('/').findIndex(part => part === path.basename(dir) || /^\$/.test(part));
            if (own >= 0) add(mention.split('/').slice(own + 1).join('/'));
        }
    }
    return [...reached].filter(rel => prose.has(rel));
}

function readSkill(dir: string): { words: number; codeLines: number; canRun: boolean; online: boolean; keys: boolean } {
    const out = { words: 0, codeLines: 0, canRun: false, online: false, keys: false };
    const prose = new Map<string, string>();
    let files = 0;
    const note = (text: string) => {
        out.online = out.online || ONLINE.test(text);
        out.keys = out.keys || KEYS.test(text);
    };
    const visit = (folder: string, depth: number) => {
        let entries: fs.Dirent[];
        try { entries = fs.readdirSync(folder, { withFileTypes: true }); } catch { return; }
        // A folder with its own SKILL.md is another skill.
        if (depth > 0 && entries.some(entry => entry.name === 'SKILL.md')) return;
        for (const entry of entries) {
            const full = path.join(folder, entry.name);
            if (entry.isDirectory()) { if (depth < 8 && !SKIP_DIRS.has(entry.name)) visit(full, depth + 1); continue; }
            const code = CODE.test(entry.name);
            if (!entry.isFile() || !(code || PROSE.test(entry.name)) || ++files > 5000) continue;
            let text: string;
            try { if (fs.statSync(full).size > 2_000_000) continue; text = fs.readFileSync(full, 'utf-8'); } catch { continue; }
            if (!code) { prose.set(path.relative(dir, full).split(path.sep).join('/'), text); continue; }
            out.codeLines += text.split('\n').filter(line => line.trim()).length;
            out.canRun = true;
            note(text);
        }
    };
    visit(dir, 0);
    for (const rel of instructionFiles(dir, prose)) {
        const text = prose.get(rel) || '';
        out.words += text.split(/\s+/).filter(Boolean).length;
        out.canRun = out.canRun || SHELL_BLOCK.test(text) || (rel === 'SKILL.md' && SHELL_TOOL.test(text));
        note(text);
    }
    return out;
}

/** True when Claude Code settings let the agent run any command without a prompt. */
export function runsWithoutAsking(home: string, cwd: string): boolean {
    return [path.join(home, '.claude', 'settings.json'), path.join(cwd, '.claude', 'settings.json'), path.join(cwd, '.claude', 'settings.local.json')].some(file => {
        try {
            const permissions = JSON.parse(fs.readFileSync(file, 'utf-8')).permissions || {};
            return permissions.defaultMode === 'bypassPermissions'
                || (Array.isArray(permissions.allow) && permissions.allow.some((rule: unknown) => /^Bash(?:\(\s*:?\*\s*\))?$/.test(String(rule))));
        } catch { return false; }
    });
}

export async function runXray(options: { home?: string; cwd?: string; path?: string; onCard?: (result: XrayResult) => void; onProgress?: (done: number, total: number) => void } = {}): Promise<XrayResult> {
    const home = options.home || os.homedir();
    const cwd = options.cwd || process.cwd();
    const roots = options.path ? [path.resolve(options.path)] : defaultSkillRoots(home, cwd);
    const short = (folder: string) => folder.startsWith(home + path.sep) ? `~${folder.slice(home.length)}` : folder;
    const seen = new Set<string>();
    const installed = installedOnly(home);
    const sources: XrayResult['sources'] = [];
    const dirs: string[] = [];
    for (const root of roots) {
        const found = discoverSkillDirs([root]).filter(dir => {
            if (!options.path && !installed(dir)) return false;
            // The same skill can sit in several places (plugin cache versions, two agents).
            try {
                const key = crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, 'SKILL.md'))).digest('hex');
                if (seen.has(key)) return false;
                seen.add(key);
                return true;
            } catch { return false; }
        });
        const inProject = !options.path && cwd !== home && root.startsWith(cwd + path.sep);
        if (found.length) sources.push({ folder: inProject ? `this project (${path.relative(cwd, root)})` : short(root), skills: found.length });
        dirs.push(...found);
    }

    const numbers: XrayNumbers = { skills: dirs.length, canRun: 0, online: 0, keys: 0, words: 0, codeLines: 0, mcpServers: 0 };
    const toCheck: XrayResult['toCheck'] = [];
    let longest: XrayResult['longest'];
    for (const dir of dirs) {
        const skill = readSkill(dir);
        numbers.words += skill.words;
        numbers.codeLines += skill.codeLines;
        if (skill.canRun) numbers.canRun++;
        if (skill.online) numbers.online++;
        if (skill.keys) numbers.keys++;
        if (!longest || skill.words > longest.words) longest = { name: path.basename(dir), words: skill.words };
    }
    if (!options.path) {
        try {
            const servers = new Set(auditDiscoveredMcpConfigs(undefined, cwd).flatMap(result => (result.servers || []).map(server => server.server)));
            numbers.mcpServers = servers.size;
        } catch { /* a broken MCP config is audit-mcp's job to explain */ }
    }
    const result: XrayResult = { numbers, sources, ...(options.path ? { onlyFolder: short(roots[0]) } : {}), shareUrl: `${SITE}/x/${encodeXray(numbers)}`, longest, toCheck, runsWithoutAsking: !options.path && runsWithoutAsking(home, cwd) };
    // The numbers are instant; reading every script for danger takes longer.
    options.onCard?.(result);
    for (const [index, dir] of dirs.entries()) {
        options.onProgress?.(index, dirs.length);
        const audit = await auditSkill(dir);
        if (audit.verdict !== 'ok') toCheck.push({ name: audit.skill, path: dir, verdict: audit.verdict });
    }
    return result;
}

const count = (value: number) => value.toLocaleString('en-US');

/** The card: everything except the safety check. */
export function formatXrayCard(result: XrayResult): string {
    const n = result.numbers;
    const type = xrayType(n);
    const lines = ['', chalk.bold.cyan('  YOUR AI AGENT, X-RAYED'), ''];
    const everything = `Everything on this computer:  ${chalk.cyan('npx xray-my-agent global')}`;
    if (n.skills === 0 && result.onlyFolder) {
        lines.push(`  No skills in ${result.onlyFolder}.`, '  Your agents can still use the ones installed elsewhere on this computer.', '', `  ${everything}`, '');
        return lines.join('\n');
    }
    if (n.skills === 0) {
        lines.push('  No agent skills installed.', chalk.dim('  Looked for Claude Code, Codex, Gemini, Cursor, Copilot, OpenCode, OpenClaw and Hermes skills.'), '',
            `  To see what a skill does before you install it: ${chalk.cyan('npx xray-my-agent <folder>')}`, '');
        return lines.join('\n');
    }
    const book = bookComparison(n.words);
    lines.push(result.onlyFolder
        ? `  Only the skills in ${result.onlyFolder}.`
        : '  Every skill installed for the AI agents on this computer, not just this project.',
        chalk.dim('  A skill is a folder of instructions an agent can follow.'), '');
    lines.push(`  ${result.onlyFolder ? 'They add up to' : 'It has'} ${chalk.bold(`${count(n.words)} words`)} of instructions${result.onlyFolder ? '' : ' installed'}${book ? `. That's ${chalk.bold(book)}.` : '.'}`);
    lines.push(`  Reading all of it would take you ${readingTime(n.words)}.`, '');
    const row = (value: number, text: string) => lines.push(`  ${chalk.bold(count(value).padStart(9))}  ${text}`);
    row(n.skills, `skill${n.skills === 1 ? '' : 's'} ${result.onlyFolder ? 'found' : 'installed'}`);
    row(n.canRun, 'include commands or code to run');
    row(n.online, 'mention the web');
    row(n.keys, 'mention passwords or API keys');
    if (n.codeLines) row(n.codeLines, 'lines of code came with them');
    if (n.mcpServers) row(n.mcpServers, `MCP server${n.mcpServers === 1 ? '' : 's'} connected`);
    lines.push('', `  Your type: ${chalk.bold.magenta(type.name)}`, `  ${type.line}`, '');
    lines.push(chalk.dim('  Where they are:'), ...[...result.sources].sort((a, b) => b.skills - a.skills).map(source => chalk.dim(`  ${count(source.skills).padStart(9)}  ${source.folder}`)));
    if (result.longest && n.skills > 1) lines.push(chalk.dim(`  Longest: ${result.longest.name} (${count(result.longest.words)} words)`));
    lines.push('', `  ${result.onlyFolder ? everything : `Only this project:  ${chalk.cyan('npx xray-my-agent project')}`}`);
    lines.push('', `  ${chalk.bold('Share your card:')} ${chalk.cyan(result.shareUrl)}`, chalk.dim('  Nothing was uploaded. The link holds only the counts above: no names, no findings.'), '');
    return lines.join('\n');
}

/** The safety check, printed after the card. */
export function formatXraySafety(result: XrayResult): string {
    if (result.numbers.skills === 0) return '';
    const lines: string[] = [];
    if (result.runsWithoutAsking) lines.push(chalk.yellow('  ! Your Claude Code settings let it run any command without asking you.'));
    const block = result.toCheck.filter(item => item.verdict === 'block');
    if (block.length) lines.push(chalk.red(`  ✗ ${block.length === 1 ? '1 skill needs' : `${block.length} skills need`} checking before you use ${block.length === 1 ? 'it' : 'them'} again: ${block.slice(0, 3).map(item => item.name).join(', ')}`));
    const review = result.toCheck.length - block.length;
    if (review) lines.push(chalk.yellow(`  ! ${review} worth a look: ${result.toCheck.filter(item => item.verdict === 'review').slice(0, 3).map(item => item.name).join(', ')}${review > 3 ? '…' : ''}`));
    lines.push(result.toCheck.length ? chalk.dim('  Details: npx @promptsonar/cli audit-skills') : chalk.green('  ✓ Safety check: no known-bad patterns found in any of them.'));
    lines.push('');
    return lines.join('\n');
}
