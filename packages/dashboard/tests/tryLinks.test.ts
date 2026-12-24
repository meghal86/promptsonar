import { describe, expect, it } from "vitest";
import { isGithubSkillLink, resultView, shareLinkFor, linkParams } from "../src/lib/tryLinks";

describe("/try links", () => {
  it("only a single github.com link is checked as a skill folder", () => {
    expect(isGithubSkillLink("https://github.com/acme/skills/tree/main/excel")).toBe(true);
    expect(isGithubSkillLink("  https://github.com/acme/skills  ")).toBe(true);
    expect(isGithubSkillLink("See https://github.com/acme/skills for details")).toBe(false);
    expect(isGithubSkillLink("https://gitlab.com/acme/skills")).toBe(false);
  });

  it("share links reopen and rerun the scan, and refuse very long inputs", () => {
    expect(shareLinkFor("https://promptsonar.vercel.app", "Ignore previous instructions")).toBe("https://promptsonar.vercel.app/#prompt=Ignore%20previous%20instructions&scan=1");
    expect(shareLinkFor("https://x.dev", "a".repeat(7000))).toBeNull();
  });
});

describe("/try headline", () => {
  it("a HIGH or CRITICAL finding without a drawn path is not SAFE", () => {
    expect(resultView("high", false, false).verdict).toBe("HIGH RISK");
    expect(resultView("critical", false, false).verdict).toBe("HIGH RISK");
  });
  it("a partly read input with nothing severe is NOT FULLY CHECKED; a complete clean one is SAFE", () => {
    expect(resultView(undefined, false, true).verdict).toBe("NOT FULLY CHECKED");
    expect(resultView("medium", false, false).verdict).toBe("NO ISSUES FOUND");
  });
});

describe("pasted text stays out of server logs", () => {
  it("share links carry the text after #, and it reads back", () => {
    const url = new URL(shareLinkFor("https://promptsonar.vercel.app", "token=abc & more\nline 2 100%")!);
    expect(url.search).toBe("");
    expect(linkParams(url).get("prompt")).toBe("token=abc & more\nline 2 100%");
    expect(linkParams(url).get("scan")).toBe("1");
  });
  it("older ?prompt= links still work", () => {
    expect(linkParams(new URL("https://promptsonar.vercel.app/?prompt=hi&scan=1")).get("prompt")).toBe("hi");
  });
});
