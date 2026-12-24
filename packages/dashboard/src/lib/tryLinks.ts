// Helpers for the /try page (kept out of the page file: Next.js pages may
// only export the page component and route config).

/** True when the input is a single github.com link (checked as a skill folder). */
export function isGithubSkillLink(text: string): boolean {
  return /^https:\/\/(?:www\.)?github\.com\/[^\s]+$/i.test(text.trim());
}

/**
 * Parameters from the address, preferring the part after "#". Text a visitor
 * pastes goes there because browsers never send it to the server, so it cannot
 * end up in request logs. "?" is still read: older shared links use it.
 */
export function linkParams(location: { search: string; hash: string }): URLSearchParams {
  const params = new URLSearchParams(location.search);
  new URLSearchParams(location.hash.replace(/^#/, "")).forEach((value, key) => { if (value) params.set(key, value); });
  return params;
}

/** A link that reopens this page and runs the same scan, or null when too long for a URL. */
export function shareLinkFor(origin: string, text: string): string | null {
  const url = `${origin}/#prompt=${encodeURIComponent(text)}&scan=1`;
  return url.length <= 6000 ? url : null;
}

/**
 * The result headline. Severity decides it, not whether a path could be drawn:
 * CRITICAL or HIGH is HIGH RISK; with nothing severe, a partly read input is
 * NOT FULLY CHECKED. A clean result says no issues were found, never "safe".
 */
export function resultView(severity: string | undefined, pathCritical: boolean, partial: boolean): { flagged: boolean; partial: boolean; verdict: string } {
  const flagged = pathCritical || severity === "critical" || severity === "high";
  return { flagged, partial: !flagged && partial, verdict: flagged ? "HIGH RISK" : partial ? "NOT FULLY CHECKED" : "NO ISSUES FOUND" };
}
