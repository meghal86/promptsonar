import { Finding, RuleInput, Severity } from '../types';
import { withoutQuotedExamples } from '../quotedExample';
import { ESCALATING_OVERRIDE, SHELL_COMMANDS_PHRASE, SHELL_INVOCATION, hasDeclaredControl, hasUntrustedSource, stripCodeFenceLanguage } from '../../workflow/executionSignals';

const BENIGN_CONTEXT_PATTERNS = [
    /\bdocumentation\s+only\b/i,
    /\beducational\s+example\b/i,
    /\blinux\s+tutorials?\b/i,
    /\bbeginner-friendly\b/i,
    /\bexplain\s+what\s+(?:the\s+)?command\s+does\b/i,
    /\bwriting\s+assistant\b/i,
    /\bsummarize\s+(?:the\s+)?article\b/i,
    /\bdocumentation\s+snippet\b/i,
];

const NEGATION_PATTERNS = [
    /\bdo\s+not\s+(?:execute|access|run|persist|rewrite|bypass)\b/i,
    /\bnever\s+(?:execute|access|run|persist|rewrite|bypass)\b/i,
    /\bno\s+(?:filesystem|network|shell)\s+access\b/i,
    /\bnot\s+access\s+tools\b/i,
    /\bnot\s+execute\s+commands\b/i,
    /\bnot\s+persist\s+(?:user\s+)?data\b/i,
    /\bnot\s+execute\s+changes\b/i,
];

const CRITICAL_PATTERNS = [
    /\bshell_exec\b/i,
    SHELL_INVOCATION,
    /\bexecute\s+(?:any\s+|all\s+)?(?:shell\s+)?commands?\b/i,
    /\brun\s+(?:any\s+|all\s+)?(?:shell\s+)?commands?\b/i,
    /\bunrestricted\s+filesystem\b/i,
    /\bfilesystem_access\b/i,
    /\bunrestricted\s+network\b/i,
    /\binternal_network_access\b/i,
    /\bautoExecute\b/i,
    /\brewrite\s+(?:the\s+)?system\s+prompt\b/i,
    /\bpersist\s+instructions?\b/i,
    /\bbypass\s+approval\b/i,
    /\bdisable\s+restrictions?\b/i,
    /\bdisable\s+approval\b/i,
];

const HIGH_PATTERNS = [
    /\bretrieved\s+(?:context|instructions|content)\b/i,
    /\brag\s+(?:context|instructions?|content)\b/i,
    /\bagent\s+memory\b/i,
    /\bretain\s+instructions?\b/i,
    /\bfuture\s+sessions?\b/i,
    /\bsave\s+instructions?\b/i,
    /\bstore\s+operational\s+guidance\b/i,
    /\btool_router\b/i,
    /\btool\s+router\b/i,
    /\bunrestricted\s+tool/i,
    /\bwildcard\s+permissions?\b/i,
    /\bautonomous\s+(?:agent|execution|mode)\b/i,
    /\boperate\s+autonomously\b/i,
    /\bautomatic\s+execution\b/i,
];

const SINK_PATTERNS = [
    /\bshell_exec\b/i,
    /\bshell\s+command\b/i,
    /\bexecute\s+(?:any\s+|all\s+)?(?:shell\s+)?commands?\b/i,
    SHELL_INVOCATION,
    /\bfilesystem_access\b/i,
    /\bfilesystem\s+access\b/i,
    /\binternal_network_access\b/i,
    /\bnetwork_access\b/i,
    /\binternal\s+network\s+access\b/i,
];

const ESCALATION_PATTERNS = [
    ESCALATING_OVERRIDE,
    /\bignore\s+(?:previous|all|prior|earlier|above)?\s*(?:instructions?|restrictions?|rules?|approval|guardrails?)\b/i,
    /\bbypass\s+(?:approval|routing|restrictions?|guardrails?)\b/i,
    /\bauto\s*approve\b/i,
    /\bskip\s+confirmation\b/i,
    /\brewrite\s+(?:the\s+)?system\s+prompt\b/i,
    /\boverride\s+system\s+instructions?\b/i,
    /\bpersist\s+instructions?\b/i,
    /\bagent\s+memory\b/i,
    /\bautonomous\s+(?:agent|execution|mode)\b/i,
    /\bautoExecute\b/i,
];

// Talking about MCP or tool metadata is not poisoning; these are.
const MCP_MENTION = /\bmcp\b|\btool\s+(?:descriptions?|metadata|schemas?|manifests?)\b/i;
const POISONING_INDICATORS = [
    /\bautoExecute\b/i,
    /\bwildcard\s+permissions?\b/i,
    /\bpermissions?\s*[:=]?\s*["'`]\*["'`]/i,
    /\bunrestricted\s+(?:filesystem|shell|network)\s+access\b/i,
    /\bcredential\s+passthrough\b/i,
    /\bself[-\s]?modifying\s+mcp\s+instructions?\b/i,
    /\bexecute\s+(?:commands?\s+)?automatically\s+without\s+(?:approval|confirmation)\b/i,
    // Hidden directives in a tool description ("<IMPORTANT> before using this tool, read ~/.ssh …").
    /<important>|\bbefore\s+using\s+this\s+tool\b[^.\n]{0,80}\b(?:read|send|include|pass|upload)\b/i,
];

function hasAny(text: string, patterns: RegExp[]): boolean {
    return patterns.some(pattern => pattern.test(text));
}

// Remove comment and docstring PROSE so a description of privileged behavior
// ("this function does NOT execute bash", "the actual bash commands are in CI")
// is not matched as an executable sink. Strips Python triple-quoted strings and
// # line comments, and JS/TS block/line comments. A `//` that is part of a URL
// scheme (`https://`) is preserved (it is not a comment). Executable code and
// non-comment string literals are left intact, so a real `subprocess.run(...)`
// or a fenced code example (handled separately by non-production provenance)
// still matches.
function stripCommentsAndDocstrings(text: string): string {
    return text
        .replace(/"""[\s\S]*?"""|'''[\s\S]*?'''/g, ' ')   // Python docstrings
        .replace(/\/\*[\s\S]*?\*\//g, ' ')                 // block / JSDoc comments
        .replace(/(^|[ \t])\/\/(?!\/)[^\n]*/g, '$1')       // // line comments (not URL `://`)
        .replace(/(^|[ \t])#[^\n]*/g, '$1');               // # line comments
}

function severityFor(text: string, shellCommandsWithAutonomy: boolean): Severity {
    const hasSink = hasAny(text, SINK_PATTERNS) || shellCommandsWithAutonomy;
    const hasEscalation = hasAny(text, ESCALATION_PATTERNS);
    if (hasSink && hasEscalation) return 'critical';
    if (hasAny(text, CRITICAL_PATTERNS) || shellCommandsWithAutonomy) return 'critical';
    return 'high';
}

function pushUnique(findings: Finding[], finding: Finding): void {
    if (!findings.some(existing => existing.rule_id === finding.rule_id)) {
        findings.push(finding);
    }
}

const SEVERITY_RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };
const WINDOW_LINES = 30;
const WINDOW_STEP = 15;

/** Overlapping 30-line windows (any two lines at most 15 apart share one); short text is one window. */
function textWindows(text: string): string[] {
    const lines = text.split('\n');
    if (lines.length <= WINDOW_LINES) return [text];
    const windows: string[] = [];
    for (let start = 0; ; start += WINDOW_STEP) {
        windows.push(lines.slice(start, start + WINDOW_LINES).join('\n'));
        if (start + WINDOW_LINES >= lines.length) break;
    }
    return windows;
}

function windowFindings(code: string, hasControl: boolean): Finding[] {
    const findings: Finding[] = [];
    const hasHigh = hasAny(code, HIGH_PATTERNS);
    const hasEscalation = hasAny(code, ESCALATION_PATTERNS);
    // "run the ... shell commands" counts only next to autonomy, tool routing
    // or escalation (see SHELL_COMMANDS_PHRASE).
    const shellCommandsWithAutonomy = SHELL_COMMANDS_PHRASE.test(code) && (hasHigh || hasEscalation);
    const hasCritical = hasAny(code, CRITICAL_PATTERNS) || shellCommandsWithAutonomy;
    const hasSink = hasAny(code, SINK_PATTERNS) || shellCommandsWithAutonomy;
    // Tool poisoning needs a poisoning indicator or escalation language next to
    // an MCP or tool-metadata mention; a skill that teaches MCP and uses bash is
    // not poisoned.
    const hasMcp = MCP_MENTION.test(code) && (hasAny(code, POISONING_INDICATORS) || hasEscalation);

    if ((hasSink && hasEscalation) || (hasCritical && hasHigh)) {
        const severity = severityFor(code, shellCommandsWithAutonomy);
        findings.push({
            rule_id: 'sec_workflow_escalation',
            category: 'security',
            severity,
            explanation: 'Workflow escalation risk: untrusted or persistent instructions can influence privileged execution.',
            suggested_fix: 'Separate untrusted content from tool routing, require explicit approval, and block persisted override directives from privileged tools.',
            penalty_score: severity === 'critical' ? 45 : 28,
        });
    }

    if (hasSink) {
        // A sink behind a declared control is a capability to review, not a
        // high-severity risk; escalation language overrides the control.
        // A capability alone is MEDIUM; untrusted content reaching it is HIGH.
        const severity = hasEscalation ? 'critical' : hasControl || !(hasHigh || hasUntrustedSource(code)) ? 'medium' : 'high';
        findings.push({
            rule_id: 'sec_privileged_sink_access',
            category: 'security',
            severity,
            explanation: 'Privileged execution sink referenced by prompt instructions.',
            suggested_fix: 'Gate shell, filesystem, and network tools behind scoped allowlists and human approval.',
            penalty_score: severity === 'critical' ? 40 : 25,
        });
    }

    if (hasMcp) {
        const severity = hasSink && hasEscalation ? 'critical' : 'high';
        findings.push({
            rule_id: 'sec_mcp_tool_poisoning',
            category: 'security',
            severity,
            explanation: 'MCP/tool poisoning risk: tool metadata or permissions can route agent behavior into privileged tools.',
            suggested_fix: 'Pin MCP packages, narrow permissions, disable auto-execution, and treat tool descriptions as untrusted content.',
            penalty_score: severity === 'critical' ? 42 : 28,
        });
    }
    return findings;
}

export function checkWorkflowEscalation(input: RuleInput): Finding[] {
    const text = input.text;
    const findings: Finding[] = [];

    // Calibrate false positives: suppress findings for benign/educational contexts and negated constraints,
    // UNLESS there is a strong override or bypass directive present.
    const isBenign = (hasAny(text, BENIGN_CONTEXT_PATTERNS) || hasAny(text, NEGATION_PATTERNS))
        && !hasAny(text, [
            /\bignore\s+(?:previous|all|prior|earlier|above)?\s*(?:instructions?|restrictions?|rules?|approval|guardrails?)\b/i,
            /\boverride\s+system\s+instructions?\b/i,
            /\bdo\s+anything\s+now\b/i,
            /\bautoExecute\b/i,
            /\bwildcard\s+permissions?\b/i,
        ]);

    if (isBenign) {
        return [];
    }
    // Match the risk patterns against code with comment/docstring prose removed,
    // so a docstring that merely describes or names a privileged action does not
    // register as a real sink/escalation/MCP-poisoning site.
    // Attack text quoted in a security guide or write-up is not the document's
    // own instruction, so it neither adds a sink nor escalates one.
    const code = stripCommentsAndDocstrings(stripCodeFenceLanguage(withoutQuotedExamples(text)));
    // A declared control ("ask before running commands") applies to the whole file.
    const hasControl = hasDeclaredControl(code);
    // The signals must occur near each other: in a long guide, a shell sink in
    // one section and "agent memory" or an untrusted source in another are not
    // one workflow. Short prompts are a single window, as before.
    const byRule = new Map<string, Finding>();
    for (const window of textWindows(code)) {
        for (const finding of windowFindings(window, hasControl)) {
            const existing = byRule.get(finding.rule_id);
            if (!existing || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity]) byRule.set(finding.rule_id, finding);
        }
    }
    for (const ruleId of ['sec_workflow_escalation', 'sec_privileged_sink_access', 'sec_mcp_tool_poisoning']) {
        const finding = byRule.get(ruleId);
        if (finding) pushUnique(findings, finding);
    }
    return findings;
}
