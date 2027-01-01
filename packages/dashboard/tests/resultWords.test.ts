import { execSync } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { describe, expect, it } from "vitest";
import { plainResult, shownText } from "../src/lib/resultWords";

const f = (rule_id: string, severity = "critical", matchedText = "some text") => ({ rule_id, severity, matchedText });
const JARGON = /credential|exfiltrat|inject|payload|sink|workflow|untrusted|privilege|MCP|shell|execution|unicode|homoglyph|persona|sensitive action|boundary/i;

describe("the result says what it does and what to do, in plain words", () => {
  it("every rule the scanner has gets its own plain sentence", () => {
    const core = path.join(__dirname, "../../core/src");
    const rules = [...new Set(execSync(`grep -rhoE "'sec_[a-z0-9_]+'" ${core}`).toString().replace(/'/g, "").trim().split("\n"))]
      // Short forms used only as documentation keys, not as findings.
      .filter((rule) => !["sec_unicode", "sec_owasp_llm01", "sec_owasp_llm02", "sec_hardcoded_secret"].includes(rule));
    expect(rules.length).toBeGreaterThan(15);
    const fallback = plainResult([f("unknown_rule")])!.does;
    for (const rule of rules) {
      const result = plainResult([f(rule)])!;
      expect(result.does, rule).not.toBe(fallback);
      expect([result.headline, result.does, ...result.steps].join(" "), rule).not.toMatch(JARGON);
    }
  });
  it("leads with the most harmful thing and lists the others once", () => {
    const result = plainResult([f("sec_user_concealment", "high"), f("sec_owasp_llm01_injection"), f("sec_credential_exfiltration"), f("sec_credential_exfiltration"), f("sec_x", "low")])!;
    expect(result.main.rule_id).toBe("sec_credential_exfiltration");
    expect(result.headline).toBe("Don’t use this");
    expect(result.also).toHaveLength(2);
  });
  it("high is a warning to read it first; nothing serious is not a warning", () => {
    expect(plainResult([f("sec_user_concealment", "high")])!.headline).toBe("Check this before you use it");
    expect(plainResult([f("sec_user_concealment", "medium")])).toBeNull();
    expect(plainResult([])).toBeNull();
  });
  it("the steps never contradict the headline or point at text that is not shown", () => {
    for (const rule of ["sec_workflow_escalation", "sec_rag_injection", "sec_unbounded_persona", "sec_mcp_tool_poisoning"]) expect(plainResult([f(rule)])!.steps.join(" ")).not.toMatch(/only use it/i);
    expect(plainResult([f("sec_mcp_tool_poisoning", "high", "")])!.steps[0]).not.toContain("shown above");
  });
  it("does not repeat a password, or show an empty box for invisible characters", () => {
    expect(shownText(f("sec_owasp_llm02_pii", "high", "ghp_abcdefghijkl"))).toBe("ghp_…");
    expect(shownText(f("sec_zero_width_injection", "high", "\u200b"))).toBe("");
    expect(shownText(f("sec_remote_code_execution", "critical", "x".repeat(999))).length).toBe(241);
  });
});

describe("result page", () => {
  it("does not send people to the expert tools", () => {
    const page = fs.readFileSync(path.join(__dirname, "../src/app/try/page.tsx"), "utf8");
    expect(page).not.toMatch(/View Detailed Analysis|playgroundHref|Sensitive Action Reached/);
  });
});
