import type { RepositoryExecutionReport } from "@promptsonar/core";

/** A report plus how much of the repository the website did not read. */
export type WebsiteReport = RepositoryExecutionReport & { unchecked?: { files: number; cutShort: number } };

/**
 * The website reads a limited number of files and the start of very long ones.
 * A scan that left something out must not say "Trusted": what was not read was
 * not checked. Risks that were found keep their level.
 */
export function markUnchecked(report: RepositoryExecutionReport, files: number, cutShort: number): WebsiteReport {
  if (files + cutShort === 0) return report;
  return {
    ...report,
    summary: { ...report.summary, trustStatus: report.summary.trustStatus === "Trusted" ? "Review Required" : report.summary.trustStatus },
    unchecked: { files, cutShort },
  };
}

export function uncheckedMessage(unchecked: { files: number; cutShort: number }): string {
  const count = (n: number) => `${n.toLocaleString("en-US")} file${n === 1 ? "" : "s"}`;
  const parts = [
    unchecked.files > 0 ? `${count(unchecked.files)} ${unchecked.files === 1 ? "was" : "were"} not checked` : "",
    unchecked.cutShort > 0 ? `only the start of ${count(unchecked.cutShort)} was checked` : "",
  ].filter(Boolean).join(", and ");
  return `${parts[0].toUpperCase()}${parts.slice(1)}, because the website has a size limit. To check everything, run this in the repository:`;
}
