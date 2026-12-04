import { beforeAll, describe, expect, it } from "vitest";
import * as path from "path";
import { crossFileFindings, evaluateArtifactText, loadCodeCapabilityGrammars } from "@promptsonar/core";
import { buildUploadedRepositoryReport, REPORT_ROOT, scanUploadedFiles } from "../src/lib/repositoryBatchScan";
import { scoreSkillFiles } from "../src/lib/skillUrlScan";
import { parityCorpus, parityExpected, paritySummary } from "../../core/test/fixtures/parityHelpers";

const relative = (filePath: string) => path.posix.relative(REPORT_ROOT, filePath.split(path.sep).join("/"));

describe("cross-surface parity: dashboard", () => {
  beforeAll(async () => { await loadCodeCapabilityGrammars(); });

  it("folder upload matches the golden result", () => {
    const entries = scanUploadedFiles(parityCorpus()).flatMap(result => result.findings.map(f => ({ file: relative(result.filePath), rule_id: f.rule_id, severity: String(f.severity) })));
    expect(paritySummary(entries)).toEqual(parityExpected());
  });

  it("folder upload with closure matches the golden result", async () => {
    const { scanResults } = await buildUploadedRepositoryReport(parityCorpus(), { useClosure: true });
    const entries = scanResults.flatMap(result => result.findings.map(f => ({ file: relative(result.filePath), rule_id: f.rule_id, severity: String(f.severity) })));
    expect(paritySummary(entries)).toEqual(parityExpected());
  }, 60_000);

  it("GitHub link scan (as /api/skill-url runs it) matches the golden result", () => {
    const files = parityCorpus();
    const result = scoreSkillFiles(files, evaluateArtifactText, crossFileFindings(files));
    const entries = result.findings.map(f => ({ file: f.file, rule_id: f.rule_id, severity: String(f.severity) }));
    expect(paritySummary(entries)).toEqual(parityExpected());
    expect(result.verdict).toBe("block");
  });
});
