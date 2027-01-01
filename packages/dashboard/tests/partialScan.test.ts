import { afterEach, describe, expect, it, vi } from "vitest";
import { markUnchecked, uncheckedMessage } from "../src/lib/partialScan";
import { fetchGithubRepoFiles } from "../src/lib/githubRepo";
import { buildRepositoryPayload, MAX_BROWSER_FILE_CHARS } from "../src/lib/repositorySelection";

const report = (trustStatus: string) => ({ summary: { trustStatus } }) as any;

describe("a partly read repository is never called Trusted", () => {
  it("Trusted is withdrawn; a found risk keeps its level; a full scan is unchanged", () => {
    expect(markUnchecked(report("Trusted"), 391, 0).summary.trustStatus).toBe("Review Required");
    expect(markUnchecked(report("Trusted"), 0, 1).summary.trustStatus).toBe("Review Required");
    expect(markUnchecked(report("High Risk"), 391, 0).summary.trustStatus).toBe("High Risk");
    expect(markUnchecked(report("Trusted"), 0, 0)).toEqual(report("Trusted"));
  });
  it("says in plain words what was left out", () => {
    expect(uncheckedMessage({ files: 1391, cutShort: 0 })).toContain("1,391 files were not checked, because");
    expect(uncheckedMessage({ files: 1, cutShort: 2 })).toContain("1 file was not checked, and only the start of 2 files was checked");
    expect(uncheckedMessage({ files: 0, cutShort: 1 })).toContain("Only the start of 1 file was checked");
  });
  it("a long file in a folder counts as cut short", async () => {
    const file = (name: string, size: number) => new File(["x".repeat(size)], name);
    const payload = await buildRepositoryPayload([file("SKILL.md", MAX_BROWSER_FILE_CHARS + 1), file("a.md", 5)]);
    expect([payload.cutShort, payload.notRead]).toEqual([1, 0]);
  });
});

describe("GitHub repository download", () => {
  afterEach(() => { vi.unstubAllGlobals(); });
  it("loads files in parallel, keeps their order, skips failures and counts long files", async () => {
    let active = 0, most = 0;
    const tree = Array.from({ length: 25 }, (_, i) => ({ path: `skills/s${String(i).padStart(2, "0")}/SKILL.md`, type: "blob" }));
    vi.stubGlobal("fetch", async (url: string) => {
      if (url.includes("/git/trees/")) return new Response(JSON.stringify({ tree }));
      active += 1; most = Math.max(most, active);
      await new Promise(resolve => setTimeout(resolve, url.includes("s00") ? 15 : 1));
      active -= 1;
      if (url.includes("s03")) return new Response("", { status: 404 });
      return new Response(url.includes("s04") ? "y".repeat(MAX_BROWSER_FILE_CHARS + 9) : url);
    });
    const result = await fetchGithubRepoFiles({ owner: "acme", repo: "skills", branch: "main" });
    expect(most).toBe(10);
    expect(result.files.map(f => f.path)).toEqual(tree.map(t => t.path).filter(p => !p.includes("s03")));
    expect(result.stats).toMatchObject({ queued: 24, excludedByPayloadLimit: 1, cutShort: 1 });
  });
});
