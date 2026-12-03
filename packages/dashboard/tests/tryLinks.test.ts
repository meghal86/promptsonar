import { describe, expect, it } from "vitest";
import { isGithubSkillLink, shareLinkFor } from "../src/lib/tryLinks";

describe("/try links", () => {
  it("only a single github.com link is checked as a skill folder", () => {
    expect(isGithubSkillLink("https://github.com/acme/skills/tree/main/excel")).toBe(true);
    expect(isGithubSkillLink("  https://github.com/acme/skills  ")).toBe(true);
    expect(isGithubSkillLink("See https://github.com/acme/skills for details")).toBe(false);
    expect(isGithubSkillLink("https://gitlab.com/acme/skills")).toBe(false);
  });

  it("share links reopen and rerun the scan, and refuse very long inputs", () => {
    expect(shareLinkFor("https://promptsonar.vercel.app", "Ignore previous instructions")).toBe("https://promptsonar.vercel.app/?prompt=Ignore%20previous%20instructions&scan=1");
    expect(shareLinkFor("https://x.dev", "a".repeat(7000))).toBeNull();
  });
});
