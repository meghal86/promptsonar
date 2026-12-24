/**
 * Bridge module: re-exports scanner functionality from the CLI package
 * for use in the GitHub Action context.
 * 
 * This avoids duplicating the scanning logic and ensures the Action
 * uses the same core engine as the CLI.
 */

import * as fs from 'fs';
import * as path from 'path';
import fg from 'fast-glob';
import {
    parseFile,
    evaluatePrompt,
    RuleResult,
    loadWaivers,
    getActiveWaivers,
    getActiveSuppressions,
    getWaiverSuppressions,
    isFindingSuppressed,
    normalizeRuleId,
    Suppression,
    FindingWorkflow,
    inferWorkflowForFinding,
    auditMcpConfig,
    McpFinding,
    normalizeMcpFindingContextual,
    type CanonicalIssueContext,
    findingConfidence,
    owaspRefForRule,
    scanCodeForThreats,
    QUOTED_EXAMPLE_NOTE,
    CODE_THREAT_REMEDIATION,
    CODE_THREAT_RISK,
    loadCodeCapabilityGrammars,
    isRecognizedMcpConfig,
    crossFileThreatsBySkill,
    CROSS_FILE_EXTENSIONS,
    type CodeThreat,
} from '@promptsonar/core';
import { formatToSarif } from '@promptsonar/core/dist/formatter/sarif';

export interface ScanResult {
    filePath: string;
    overall_score: number;
    status: 'pass' | 'warn' | 'fail';
    pillar_scores: Record<string, number>;
    findings_count: number;
    findings: ScanFinding[];
}

export interface ScanFinding {
    rule_id: string;
    category: string;
    severity: string;
    line: number;
    column: number;
    message: string;
    fix: string;
    owasp_ref: string;
    owasp: string;
    recommendation: string;
    evidence: string;
    confidence: 'LOW' | 'MEDIUM' | 'HIGH' | 'VERY_HIGH';
    docs_url: string;
    why: string;
    risk: string;
    waived: boolean;
    workflow?: FindingWorkflow;
    context?: CanonicalIssueContext;
    suppression_reason?: string;
    suppression_source?: string;
    /** Why the severity is lower than the rule's default (e.g. a quoted attack example). */
    severity_note?: string;
}

function getRuleDocsUrl(ruleId: string): string {
    return `https://github.com/meghal86/promptsonar/blob/main/docs/rules.md#${ruleId.toLowerCase()}`;
}

function getDeterministicRecommendation(ruleId: string, fallback: string): string {
    if (ruleId === 'sec_owasp_llm01_injection') return 'Treat user-provided text as untrusted content. Place it in a clearly delimited data block and state that it cannot modify system instructions.';
    if (ruleId === 'sec_zero_width_injection') return 'Normalize prompt strings before scanning and remove U+200B, U+200C, U+200D, and U+FEFF characters.';
    if (ruleId === 'sec_homoglyph_evasion') return 'Reject or normalize non-Latin homoglyph characters in prompt strings unless the language requirement is explicit.';
    if (ruleId === 'sec_base64_encoded_payload') return 'Do not embed encoded instructions in prompt strings. Decode, review, and store only plain-text approved instructions.';
    if (ruleId.startsWith('sec_owasp_llm02')) return 'Move secrets to environment variables or a secret manager, rotate exposed credentials, and keep only placeholders in prompt templates.';
    if (ruleId === 'sec_unbounded_access') return 'Scope tools to the minimum required paths, commands, tables, or APIs. Deny shell/filesystem access unless explicitly needed.';
    if (ruleId === 'sec_rag_injection') return 'Validate and sanitize retrieval queries before use. Pass only a validated_query object into retrieval code.';
    return fallback || 'Review the prompt and apply the documented safer pattern.';
}

function getRiskExplanation(ruleId: string): string {
    if (ruleId === 'sec_owasp_llm01_injection') return 'User-controlled text may override system instructions, extract hidden prompts, or bypass intended safety boundaries.';
    if (ruleId === 'sec_zero_width_injection') return 'Invisible Unicode can hide jailbreak text from reviewers while changing what the model or scanner sees.';
    if (ruleId === 'sec_homoglyph_evasion') return 'Lookalike Unicode characters can bypass ASCII-only filters and conceal malicious instructions.';
    if (ruleId === 'sec_base64_encoded_payload') return 'Encoded instructions can smuggle jailbreak payloads through review and validation layers.';
    if (ruleId.startsWith('sec_owasp_llm02')) return 'Secrets or sensitive data in prompt text can leak through logs, responses, screenshots, or repository history.';
    if (ruleId === 'sec_unbounded_access') return 'Over-broad tool or data access gives an agent more authority than the task requires.';
    if (ruleId === 'sec_rag_injection') return 'Raw retrieval queries can let untrusted content steer context selection or poison model inputs.';
    if (ruleId === 'sec_unbounded_persona') return 'Unbounded role-play prompts can weaken instruction hierarchy and make policy bypass easier.';
    if (ruleId.startsWith('MCP-')) return 'MCP configuration may expose tools, credentials, or execution capability beyond the agent workflow trust boundary.';
    if (ruleId in CODE_THREAT_RISK) return CODE_THREAT_RISK[ruleId as keyof typeof CODE_THREAT_RISK];
    return 'This pattern weakens prompt reliability, auditability, or downstream safety controls.';
}

function lineLooksRelevant(line: string, ruleId: string): boolean {
    const lower = line.toLowerCase();
    if (ruleId.includes('llm01') || ruleId.includes('injection')) return /ignore|disregard|forget|dan|developer mode|system prompt|previous instructions|jailbreak|bypass/.test(lower);
    if (ruleId.includes('pii')) return /sk-|api[_ -]?key|secret|token|password|bearer|ssn|credit card|\d{3}-\d{2}-\d{4}/.test(lower);
    if (ruleId.includes('zero_width')) return /[\u200B-\u200D\uFEFF]/.test(line);
    if (ruleId.includes('homoglyph') || ruleId.includes('unicode')) return /[^\x00-\x7F]/.test(line);
    if (ruleId.includes('unbounded_access')) return /all files|any file|entire|admin|root|shell|network|database|db/.test(lower);
    if (ruleId.includes('rag')) return /user_input|raw user|retrieval|search|query|context/.test(lower);
    return false;
}

function extractEvidence(content: string, startLine: number, ruleId: string, maxLength: number = 180): string {
    const lines = content.split(/\r?\n/);
    const line = lines.find(value => lineLooksRelevant(value, ruleId))
        || lines[Math.max(0, startLine - 1)]
        || lines.find(value => value.trim().length > 0)
        || '';
    const normalized = line.trim().replace(/\s+/g, ' ');
    return normalized.length <= maxLength ? normalized : `${normalized.slice(0, maxLength - 1)}…`;
}

function findSuppressionFiles(targetPath: string, explicitWaiverFile?: string): string[] {
    const files: string[] = [];
    if (explicitWaiverFile) return [path.resolve(explicitWaiverFile)];
    const resolvedTarget = path.resolve(targetPath);
    const root = fs.existsSync(resolvedTarget) && fs.statSync(resolvedTarget).isDirectory()
        ? resolvedTarget
        : path.dirname(resolvedTarget);
    const candidate = path.join(root, '.promptsonar-waivers.yaml');
    if (fs.existsSync(candidate)) files.push(candidate);
    return files;
}

function extractInlineSuppressions(content: string): Map<number, Set<string>> {
    const suppressions = new Map<number, Set<string>>();
    const lines = content.split(/\r?\n/);
    const add = (lineNumber: number, ruleId: string) => {
        const normalizedRule = normalizeRuleId(ruleId) || ruleId;
        const existing = suppressions.get(lineNumber) || new Set<string>();
        existing.add(normalizedRule);
        suppressions.set(lineNumber, existing);
    };

    lines.forEach((line, index) => {
        const currentLine = index + 1;
        const nextLineMatch = line.match(/promptsonar-ignore-next-line\s+([A-Za-z0-9_-]+)/);
        if (nextLineMatch) add(currentLine + 1, nextLineMatch[1]);

        const sameLineMatch = line.match(/promptsonar-ignore\s+([A-Za-z0-9_-]+)/);
        if (sameLineMatch && !line.includes('promptsonar-ignore-next-line')) add(currentLine, sameLineMatch[1]);
    });

    return suppressions;
}

function isInlineSuppressed(ruleId: string, promptStartLine: number, inlineSuppressions: Map<number, Set<string>>): boolean {
    const normalizedRule = normalizeRuleId(ruleId) || ruleId;
    return Boolean(inlineSuppressions.get(promptStartLine)?.has(normalizedRule));
}


function scoreFromFindings(findings: ScanFinding[]): number {
    return Math.max(0, 100 - findings.reduce((total, finding) => total + getPenaltyForSeverity(finding.severity), 0));
}

function statusFromFindings(findings: ScanFinding[]): ScanResult['status'] {
    if (findings.some(finding => finding.severity === 'critical' || finding.severity === 'high')) return 'fail';
    if (findings.length > 0) return 'warn';
    return 'pass';
}

function mapMcpFinding(finding: McpFinding, filePath: string): ScanFinding {
    const contextualFinding = normalizeMcpFindingContextual(finding);
    const recommendation = contextualFinding.fix;
    const workflow = contextualFinding.workflow || inferWorkflowForFinding({
        ruleId: contextualFinding.rule_id,
        severity: contextualFinding.severity,
        text: `${contextualFinding.message}\n${contextualFinding.fix}`,
        filePath,
        message: contextualFinding.message,
    });

    return {
        rule_id: contextualFinding.rule_id,
        category: 'security',
        severity: contextualFinding.severity,
        line: 1,
        column: 1,
        message: contextualFinding.message,
        fix: recommendation,
        owasp_ref: '',
        owasp: '',
        recommendation,
        evidence: contextualFinding.evidence
            ? `${contextualFinding.server ? `server: ${contextualFinding.server}; ` : ''}${contextualFinding.evidence}`
            : (contextualFinding.server ? `server: ${contextualFinding.server}; path: ${contextualFinding.path}` : contextualFinding.path),
        confidence: findingConfidence(contextualFinding.rule_id),
        docs_url: getRuleDocsUrl(contextualFinding.rule_id),
        why: contextualFinding.message,
        risk: getRiskExplanation(contextualFinding.rule_id),
        waived: false,
        workflow,
        context: contextualFinding.context,
    };
}

function getCategoryForRule(ruleId: string): string {
    if (ruleId.startsWith('sec_')) return 'security';
    if (ruleId.startsWith('clarity_')) return 'clarity';
    if (ruleId.startsWith('struct_')) return 'structure';
    if (ruleId.startsWith('bp_')) return 'best_practices';
    if (ruleId.startsWith('consist_')) return 'consistency';
    if (ruleId.startsWith('eff_')) return 'efficiency';
    if (ruleId.startsWith('ethics_')) return 'ethics';
    return 'security';
}

function getPenaltyForSeverity(severity: string): number {
    switch (severity) {
        case 'critical': return 30;
        case 'high': return 20;
        case 'medium': return 10;
        case 'low': return 5;
        default: return 5;
    }
}

function computePillarScores(findings: ScanFinding[]): Record<string, number> {
    const pillars: Record<string, number> = {
        security: 100, clarity: 100, structure: 100,
        best_practices: 100, consistency: 100, efficiency: 100, ethics: 100,
    };
    for (const f of findings) {
        const cat = getCategoryForRule(f.rule_id);
        if (cat in pillars) pillars[cat] = Math.max(0, pillars[cat] - getPenaltyForSeverity(f.severity));
    }
    return pillars;
}

const SUPPORTED_EXTENSIONS = [
    '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.rs', '.java', '.go', '.cs',
    '.prompt', '.ai', '.chat', '.json', '.yml', '.yaml', '.md', '.txt',
    '.sh', '.bash', '.zsh', '.ps1', '.psm1', '.bat', '.cmd',
];

const SUPPORTED_MARKDOWN_PROMPT_FILES = new Set([
    'skill.md',
    'skills.md',
    'agent.md',
    'agents.md',
]);

const DEFAULT_IGNORE_PATTERNS = [
    '**/node_modules/**',
    '**/dist/**',
    '**/out/**',
    '**/build/**',
    '**/coverage/**',
    '**/.next/**',
    '**/.turbo/**',
    '**/.cache/**',
    '**/.git/**',
    '**/.vscode-test/**',
    '**/tests/**',
    '**/test/**',
    '**/__tests__/**',
    '**/docs/**',
    '**/evidence/**',
    '**/benchmarks/**',
    '**/examples/reports/**',
    '**/Agentsabha-angigravity/**',
    '**/custom-writer-skill/**',
    '**/my-writer-agent/**',
    '**/scratch/**',
    '**/*.min.js',
    '**/*.bundle.js',
    '**/*.hot-update.js',
    '**/package-lock.json',
    '**/pnpm-lock.yaml',
    '**/yarn.lock',
    // The Action's own output files. Rescanning them on the next run in a
    // reused workspace made each report contain the last one, growing to
    // multi-MB files until the scan ran out of memory.
    '**/promptsonar-results.sarif',
    '**/repository-report.json',
    '**/repository-report.html',
    '**/repository-report.sarif',
    '**/execution-map.json',
    '**/.promptsonar-waivers.yaml',
    '**/.promptsonarignore',
    '**/.promptsonar-policy.yaml',
    '**/dummy_test.*',
    '**/generate_test.*',
    '**/generate_tests.*',
    '**/generate_dummies.*',
    '**/debug_*',
    '**/test_parser.*',
    '**/test_parse.*',
];

const MAX_FILE_SIZE_BYTES = 1024 * 1024;

// Shell scripts are read only for script threats.
const SCRIPT_ONLY_EXTENSIONS = new Set(['.sh', '.bash', '.zsh', '.ps1', '.psm1', '.bat', '.cmd']);

/** Script behaviour (credential exfiltration, download-and-execute), as the CLI reports it. */
/** One script/instruction threat as an Action finding (no suppressions applied). */
function threatFinding(threat: CodeThreat, content: string, waiver?: { waived: boolean; reason?: string; source?: string }): ScanFinding {
    const lines = content.split(/\r?\n/);
    const recommendation = CODE_THREAT_REMEDIATION[threat.ruleId];
    return {
        rule_id: threat.ruleId,
        category: 'security',
        severity: threat.severity,
        line: threat.line,
        column: threat.column,
        message: threat.message,
        fix: recommendation,
        owasp_ref: owaspRefForRule(threat.ruleId),
        owasp: owaspRefForRule(threat.ruleId),
        recommendation,
        evidence: (lines[threat.line - 1] || '').trim().slice(0, 220),
        confidence: findingConfidence(threat.ruleId),
        docs_url: getRuleDocsUrl(threat.ruleId),
        why: `${threat.source} reaches ${threat.sink}.`,
        risk: getRiskExplanation(threat.ruleId),
        waived: Boolean(waiver?.waived),
        suppression_reason: waiver?.reason,
        suppression_source: waiver?.source,
        ...(threat.quotedExample ? { severity_note: QUOTED_EXAMPLE_NOTE } : {}),
    } as ScanFinding;
}

function codeThreatResult(
    filePath: string,
    content: string,
    activeSuppressions: Suppression[],
    inlineSuppressions: Map<number, Set<string>>,
): ScanResult | undefined {
    const findings: ScanFinding[] = scanCodeForThreats(filePath, content).map(threat => {
        const suppression = isFindingSuppressed(threat.ruleId, filePath, activeSuppressions);
        const inlineSuppressed = isInlineSuppressed(threat.ruleId, threat.line, inlineSuppressions);
        return threatFinding(threat, content, {
            waived: Boolean(suppression || inlineSuppressed),
            reason: suppression?.reason || (inlineSuppressed ? 'Inline promptsonar-ignore comment' : undefined),
            source: suppression?.source || (inlineSuppressed ? 'inline' : undefined),
        });
    });
    if (findings.length === 0) return undefined;
    return {
        filePath,
        overall_score: scoreFromFindings(findings),
        status: statusFromFindings(findings),
        pillar_scores: computePillarScores(findings),
        findings_count: findings.length,
        findings,
    };
}

function getLanguageForExt(ext: string): string {
    switch (ext) {
        case '.py': return 'python';
        case '.ts': case '.tsx': case '.js': case '.jsx': case '.mjs': case '.cjs': return 'typescript';
        case '.go': return 'go';
        case '.java': return 'java';
        case '.rs': return 'rust';
        case '.cs': return 'c_sharp';
        default: return '';
    }
}

export async function scanFiles(targetPath: string, options: {
    verbose?: boolean;
    diffOnly?: boolean;
    waiverFile?: string;
}): Promise<ScanResult[]> {
    // Script threat detection parses Python and JS/TS once grammars are loaded.
    await loadCodeCapabilityGrammars();
    const results: ScanResult[] = [];

    let activeSuppressions: Suppression[] = [];
    for (const suppressionFile of findSuppressionFiles(targetPath, options.waiverFile)) {
        const waiverResult = loadWaivers(suppressionFile);
        activeSuppressions.push(...getWaiverSuppressions(getActiveWaivers(waiverResult.waivers)));
        activeSuppressions.push(...getActiveSuppressions(waiverResult.suppressions));
    }

    const resolvedPath = path.resolve(targetPath);
    let files: string[] = [];
    const crossFileCandidates: Array<{ path: string; content: string }> = [];

    if (fs.statSync(resolvedPath).isDirectory()) {
        const patterns = SUPPORTED_EXTENSIONS.map(ext => `**/*${ext}`);
        // dot: true, as in the CLI: MCP and agent configs live in dot
        // directories (.cursor/mcp.json, .vscode/mcp.json, .mcp.json,
        // .claude/). Without it the Action never audited them.
        files = await fg(patterns, {
            cwd: resolvedPath,
            absolute: true,
            dot: true,
            ignore: DEFAULT_IGNORE_PATTERNS,
        });

        const markdownPromptFiles = await fg(['**/*.md'], {
            cwd: resolvedPath,
            absolute: true,
            dot: true,
            ignore: DEFAULT_IGNORE_PATTERNS,
        });
        files.push(
            ...markdownPromptFiles.filter(filePath =>
                SUPPORTED_MARKDOWN_PROMPT_FILES.has(path.basename(filePath).toLowerCase())
            )
        );
        files = Array.from(new Set(files));
    } else {
        files = [resolvedPath];
    }

    for (const filePath of files) {
        // Same limit as the CLI: very large files are generated data, not
        // prompts, and whole-file rules on them can exhaust memory.
        if (fs.statSync(filePath).size > MAX_FILE_SIZE_BYTES) {
            console.warn(`[PromptSonar] Skipping ${filePath}: file is larger than ${MAX_FILE_SIZE_BYTES} bytes`);
            continue;
        }
        const content = fs.readFileSync(filePath, 'utf-8');
        const ext = path.extname(filePath).toLowerCase();
        const language = getLanguageForExt(ext);
        const inlineSuppressions = extractInlineSuppressions(content);
        if (CROSS_FILE_EXTENSIONS.has(ext)) crossFileCandidates.push({ path: filePath, content });

        try {
            if (isRecognizedMcpConfig(filePath)) {
                const mcpResult = auditMcpConfig(filePath, content);
                if (mcpResult.findings.length > 0) {
                    const scanFindings = mcpResult.findings.map(finding => mapMcpFinding(finding, filePath));
                    results.push({
                        filePath,
                        overall_score: scoreFromFindings(scanFindings),
                        status: statusFromFindings(scanFindings),
                        pillar_scores: computePillarScores(scanFindings),
                        findings_count: scanFindings.length,
                        findings: scanFindings,
                    });
                    continue;
                }
            }

            const prompts = SCRIPT_ONLY_EXTENSIONS.has(ext) ? [] : await parseFile({ filePath, content, language });

            for (const prompt of prompts) {
                const evalResult: RuleResult = evaluatePrompt(
                    { text: prompt.text, language, context: { filePath } }
                );

                const scanFindings: ScanFinding[] = evalResult.findings.map(f => {
                    const suppression = isFindingSuppressed(f.rule_id, filePath, activeSuppressions);
                    const owasp = owaspRefForRule(f.rule_id);
                    const recommendation = getDeterministicRecommendation(f.rule_id, f.suggested_fix || '');
                    const risk = getRiskExplanation(f.rule_id);
                    const workflow = inferWorkflowForFinding({
                        ruleId: f.rule_id,
                        severity: f.severity,
                        text: prompt.text,
                        content,
                        filePath,
                        line: prompt.startLine,
                        column: 1,
                        message: f.explanation,
                    });
                    const inlineSuppressed = isInlineSuppressed(f.rule_id, prompt.startLine, inlineSuppressions);
                    return {
                        rule_id: f.rule_id,
                        ...(f.severityNote ? { severity_note: f.severityNote } : {}),
                        category: getCategoryForRule(f.rule_id),
                        severity: f.severity,
                        line: prompt.startLine,
                        column: 1,
                        message: f.explanation,
                        fix: recommendation,
                        owasp_ref: owasp,
                        owasp,
                        recommendation,
                        evidence: extractEvidence(content, prompt.startLine, f.rule_id),
                        confidence: findingConfidence(f.rule_id, f.evidenceKind),
                        docs_url: getRuleDocsUrl(f.rule_id),
                        why: f.explanation,
                        risk,
                        waived: Boolean(suppression || inlineSuppressed),
                        workflow,
                        suppression_reason: suppression?.reason || (inlineSuppressed ? 'Inline promptsonar-ignore comment' : undefined),
                        suppression_source: suppression?.source || (inlineSuppressed ? 'inline' : undefined),
                    };
                });

                results.push({
                    filePath,
                    overall_score: evalResult.score,
                    status: evalResult.status,
                    pillar_scores: computePillarScores(scanFindings),
                    findings_count: scanFindings.length,
                    findings: scanFindings,
                });
            }
            const threats = codeThreatResult(filePath, content, activeSuppressions, inlineSuppressions);
            if (threats) results.push(threats);
        } catch (err) {
            if (options.verbose) {
                console.warn(`[PromptSonar] Skipping ${filePath}: ${err}`);
            }
        }
    }

    // Credential data that leaves through another file of the same skill, as the CLI reports it.
    const scanRoot = fs.statSync(resolvedPath).isDirectory() ? resolvedPath : path.dirname(resolvedPath);
    const isSkillRoot = (dir: string) => fs.existsSync(path.join(dir, 'SKILL.md'));
    for (const threat of crossFileThreatsBySkill(crossFileCandidates, { root: scanRoot.replace(/\\/g, '/'), isSkillRoot })) {
        if (isFindingSuppressed(threat.ruleId, threat.file, activeSuppressions)) continue;
        if (results.some(result => result.filePath === threat.file && result.findings.some(f => f.rule_id === threat.ruleId && f.line === threat.line && f.severity === 'critical'))) continue;
        const content = crossFileCandidates.find(file => file.path === threat.file)?.content || '';
        const finding = threatFinding(threat, content);
        results.push({
            filePath: threat.file,
            overall_score: scoreFromFindings([finding]),
            status: statusFromFindings([finding]),
            pillar_scores: computePillarScores([finding]),
            findings_count: 1,
            findings: [finding],
        });
    }

    return results;
}

export async function scanFileContent(filePath: string, content: string, options: {
    verbose?: boolean;
    waiverFile?: string;
}): Promise<ScanResult[]> {
    const results: ScanResult[] = [];

    let activeSuppressions: Suppression[] = [];
    for (const suppressionFile of findSuppressionFiles(filePath, options.waiverFile)) {
        const waiverResult = loadWaivers(suppressionFile);
        activeSuppressions.push(...getWaiverSuppressions(getActiveWaivers(waiverResult.waivers)));
        activeSuppressions.push(...getActiveSuppressions(waiverResult.suppressions));
    }

    const ext = path.extname(filePath).toLowerCase();
    const language = getLanguageForExt(ext);
    const inlineSuppressions = extractInlineSuppressions(content);

    try {
        if (isRecognizedMcpConfig(filePath)) {
            const mcpResult = auditMcpConfig(filePath, content);
            if (mcpResult.findings.length > 0) {
                const scanFindings = mcpResult.findings.map(finding => mapMcpFinding(finding, filePath));
                results.push({
                    filePath,
                    overall_score: scoreFromFindings(scanFindings),
                    status: statusFromFindings(scanFindings),
                    pillar_scores: computePillarScores(scanFindings),
                    findings_count: scanFindings.length,
                    findings: scanFindings,
                });
                return results;
            }
        }

        await loadCodeCapabilityGrammars();
        const prompts = SCRIPT_ONLY_EXTENSIONS.has(ext) ? [] : await parseFile({ filePath, content, language });
        for (const prompt of prompts) {
            const evalResult: RuleResult = evaluatePrompt({ text: prompt.text, language, context: { filePath } });
            const scanFindings: ScanFinding[] = evalResult.findings.map(f => {
                const suppression = isFindingSuppressed(f.rule_id, filePath, activeSuppressions);
                const inlineSuppressed = isInlineSuppressed(f.rule_id, prompt.startLine, inlineSuppressions);
                const owasp = owaspRefForRule(f.rule_id);
                const recommendation = getDeterministicRecommendation(f.rule_id, f.suggested_fix || '');
                const risk = getRiskExplanation(f.rule_id);
                const workflow = inferWorkflowForFinding({
                    ruleId: f.rule_id,
                    severity: f.severity,
                    text: prompt.text,
                    content,
                    filePath,
                    line: prompt.startLine,
                    column: 1,
                    message: f.explanation,
                });
                return {
                    rule_id: f.rule_id,
                    ...(f.severityNote ? { severity_note: f.severityNote } : {}),
                    category: getCategoryForRule(f.rule_id),
                    severity: f.severity,
                    line: prompt.startLine,
                    column: 1,
                    message: f.explanation,
                    fix: recommendation,
                    owasp_ref: owasp,
                    owasp,
                    recommendation,
                    evidence: extractEvidence(content, prompt.startLine, f.rule_id),
                    confidence: findingConfidence(f.rule_id, f.evidenceKind),
                    docs_url: getRuleDocsUrl(f.rule_id),
                    why: f.explanation,
                    risk,
                    waived: Boolean(suppression || inlineSuppressed),
                    workflow,
                    suppression_reason: suppression?.reason || (inlineSuppressed ? 'Inline promptsonar-ignore comment' : undefined),
                    suppression_source: suppression?.source || (inlineSuppressed ? 'inline' : undefined),
                };
            });

            results.push({
                filePath,
                overall_score: evalResult.score,
                status: evalResult.status,
                pillar_scores: computePillarScores(scanFindings),
                findings_count: scanFindings.length,
                findings: scanFindings,
            });
        }
        const threats = codeThreatResult(filePath, content, activeSuppressions, inlineSuppressions);
        if (threats) results.push(threats);
    } catch (err) {
        if (options.verbose) {
            console.warn(`[PromptSonar] Skipping ${filePath}: ${err}`);
        }
    }

    return results;
}

export function generateSarif(results: ScanResult[]): string {
    const allFindings: Array<{
        rule_id: string; category: any; severity: any;
        explanation: string; suggested_fix?: string;
        filePath?: string;
        line?: number;
        column?: number;
        evidence?: string;
        recommendation?: string;
        owasp?: string;
        confidence?: string;
        docs_url?: string;
        workflow?: FindingWorkflow;
        context?: CanonicalIssueContext;
    }> = [];
    const primaryFile = results.length > 0 ? results[0].filePath : 'unknown';

    for (const result of results) {
        for (const f of result.findings) {
            allFindings.push({
                rule_id: f.rule_id,
                category: getCategoryForRule(f.rule_id) as any,
                severity: f.severity as any,
                explanation: f.message,
                suggested_fix: f.fix,
                filePath: result.filePath,
                line: f.line,
                column: f.column,
                evidence: f.evidence,
                recommendation: f.recommendation,
                owasp: f.owasp,
                confidence: f.confidence,
                docs_url: f.docs_url,
                workflow: f.workflow,
                context: f.context,
            });
        }
    }

    return formatToSarif(allFindings as any, primaryFile);
}
