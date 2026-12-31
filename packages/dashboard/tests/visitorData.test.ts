import { execSync } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { describe, expect, it } from "vitest";
import { shouldReadRepositoryPath } from "../src/lib/repositorySelection";
import { scanUploadedFiles } from "../src/lib/repositoryBatchScan";

const read = (file: string) => fs.readFileSync(path.join(__dirname, "..", file), "utf8");

describe("what a visitor scans stays theirs", () => {
  it("the server keeps no reports and has no way to read one back", () => {
    expect(read("src/app/api/repository/route.ts")).not.toMatch(/function GET|scanId/);
    expect(execSync("git grep -l -i reportCache -- src || true", { cwd: path.join(__dirname, "..") }).toString()).toBe("");
  });
  it(".env files never leave the visitor's computer", () => {
    for (const name of [".env", "app/.env", ".env.local", "app/.env.production", "prod.env"]) expect(shouldReadRepositoryPath(name, "text/plain")).toBe(false);
  });
  it("pages load no fonts or styles from other sites", () => {
    expect(read("src/app/globals.css")).not.toMatch(/https?:\/\//);
  });
});

describe("folder scan reads what the CLI reads", () => {
  it("scripts are included", () => {
    for (const name of ["skills/a/scripts/push.sh", "a.ps1", "a.mjs", "a.py", "a.go"]) expect(shouldReadRepositoryPath(name)).toBe(true);
  });
  it("wording rules do not apply to a shell script; secrets still do", () => {
    const ids = (content: string) => scanUploadedFiles([{ path: "scripts/a.sh", content }]).flatMap(result => result.findings.map(f => f.rule_id));
    expect(ids("#!/bin/sh\n# you are a helpful assistant, do things as needed\nls\n")).toEqual([]);
    expect(ids(`#!/bin/sh\nexport TOKEN=ghp_${"a1B2c3D4e5".repeat(4).slice(0, 36)}\n`)).toContain("sec_owasp_llm02_pii");
  });
});

describe("front page", () => {
  const page = read("src/app/try/page.tsx");
  it("sends folder scans to the full scanner", () => {
    expect(page).toContain('href="/repository-v2#folder"');
    expect(page).not.toContain("webkitdirectory");
  });
  it("shows no made-up confidence", () => {
    expect(page).not.toMatch(/Confidence/);
  });
});
