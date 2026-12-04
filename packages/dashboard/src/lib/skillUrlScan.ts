// Combine per-file results for a skill folder into one verdict, in the shape
// /api/playground returns ({ score, status, findings }), each finding tagged
// with its file.

type Evaluation = { score: number; status: 'pass' | 'warn' | 'fail'; findings: any[] };
const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export function scoreSkillFiles(
  files: Array<{ path: string; content: string }>,
  evaluate: (text: string, filePath: string) => Evaluation,
  // Findings that span files (a credential read in one script, sent by another), already tagged with `file`.
  crossFile: any[] = [],
): Evaluation & { worstSeverity: string; verdict: 'block' | 'review' | 'ok' } {
  let score = 100;
  let status: Evaluation['status'] = 'pass';
  const findings: any[] = [];
  for (const file of files) {
    const result = evaluate(file.content, file.path);
    score = Math.min(score, result.score);
    if (result.status === 'fail' || (result.status === 'warn' && status === 'pass')) status = result.status;
    findings.push(...result.findings.map(finding => ({ ...finding, file: file.path })));
  }
  for (const finding of crossFile) {
    // Already reported as critical by that file's own check.
    if (findings.some(f => f.file === finding.file && f.rule_id === finding.rule_id && f.line === finding.line && f.severity === 'critical')) continue;
    findings.push(finding);
    if (finding.severity === 'critical') { status = 'fail'; score = Math.min(score, 60); }
  }
  findings.sort((a, b) => (RANK[b.severity] || 0) - (RANK[a.severity] || 0));
  const worstSeverity = findings[0]?.severity || 'none';
  const verdict = worstSeverity === 'critical' ? 'block' : worstSeverity === 'high' ? 'review' : 'ok';
  return { score, status, findings, worstSeverity, verdict };
}
