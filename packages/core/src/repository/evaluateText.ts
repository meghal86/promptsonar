import { evaluatePrompt, scoreFindings } from '../rules';
import type { Finding } from '../rules/types';
import type { FindingWorkflow, WorkflowNode, WorkflowNodeType } from '../workflow/types';
import { QUOTED_EXAMPLE_NOTE } from '../rules/quotedExample';
import { CODE_THREAT_REMEDIATION, scanCodeForThreats, type CodeThreat } from './codeThreats';

// The sensitive actions each threat rule reaches, in order.
const THREAT_SINKS: Record<string, WorkflowNodeType[]> = {
    sec_remote_code_execution: ['shell_execution', 'network_access'],
    sec_credential_exfiltration: ['credential_store', 'network_access'],
    sec_destructive_command: ['shell_execution', 'filesystem_access'],
    sec_privilege_escalation: ['shell_execution', 'policy_override'],
    sec_persistence: ['shell_execution', 'filesystem_access'],
    sec_approval_bypass: ['policy_override', 'tool_execution'],
};
const SINK_LABEL: Partial<Record<WorkflowNodeType, string>> = {
    shell_execution: 'Shell execution', network_access: 'Network access', credential_store: 'Credentials',
    filesystem_access: 'File system', policy_override: 'Permission change', tool_execution: 'Tool execution',
};

/** The path a critical or high threat describes: the pasted (third-party) text reaching its sinks. */
function threatWorkflow(threat: CodeThreat): FindingWorkflow | undefined {
    if (threat.severity !== 'critical' && threat.severity !== 'high') return undefined;
    const sinks = THREAT_SINKS[threat.ruleId] || ['tool_execution'];
    const nodes: WorkflowNode[] = [
        { id: 'skill_instructions', label: 'Skill instructions', type: 'untrusted_content', trust: 'untrusted', confidence: 'high', reason: 'Instructions from a skill or prompt the user did not write.' },
        ...sinks.map(type => ({ id: type, label: SINK_LABEL[type] || type, type, trust: 'privileged' as const, confidence: 'high' as const, reason: threat.message })),
    ];
    const risk = threat.severity;
    const recommendation = CODE_THREAT_REMEDIATION[threat.ruleId];
    return {
        path: {
            nodes,
            edges: nodes.slice(1).map((node, i) => ({ from: nodes[i].id, to: node.id, type: i === 0 ? 'instruction_flow' as const : 'tool_call' as const, risk, reason: threat.message, confidence: 'high' as const })),
            summary: threat.message, risk, trustBoundaryCrossed: true, privilegedSinkReached: true, recommendation, confidence: 'high',
            explanation: [threat.message],
        },
        source: 'untrusted_content', sink: sinks[sinks.length - 1], trustBoundary: 'third-party skill text to the user\'s machine',
        risk, recommendation, confidence: 'high', explanation: [threat.message],
    };
}

/**
 * Prompt rules and script/instruction threat rules on one pasted text (a
 * prompt, a SKILL.md, an agent instruction file), scored together. Used where
 * there is no file on disk: the web playground and editor previews.
 * `threatPath` decides how the threat rules read the text (default: as skill
 * instructions); call loadCodeCapabilityGrammars() first for code paths.
 */
export function evaluateTextWithThreats(text: string, options: { filePath?: string; threatPath?: string } = {}): ReturnType<typeof evaluatePrompt> {
    const evaluation = evaluatePrompt({ text, context: { filePath: options.filePath || 'prompt.md' } });
    const lines = text.split(/\r?\n/);
    const threats: Finding[] = scanCodeForThreats(options.threatPath || 'SKILL.md', text).map(threat => ({
        rule_id: threat.ruleId,
        category: 'security' as const,
        severity: threat.severity,
        explanation: threat.message,
        suggested_fix: CODE_THREAT_REMEDIATION[threat.ruleId],
        matchedText: (lines[threat.line - 1] || '').trim().slice(0, 220),
        ...(threat.quotedExample ? { severityNote: QUOTED_EXAMPLE_NOTE } : {}),
        ...(threatWorkflow(threat) ? { workflow: threatWorkflow(threat) } : {}),
        line: threat.line,
    } as Finding));
    if (threats.length === 0) return evaluation;
    const findings = [...threats, ...(evaluation.findings as Finding[])];
    const { score, status } = scoreFindings(findings);
    return { score: Math.min(score, evaluation.score), status: status === 'fail' || evaluation.status === 'fail' ? 'fail' : status, findings: findings as any };
}
