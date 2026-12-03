// Helpers for the /try page (kept out of the page file: Next.js pages may
// only export the page component and route config).

/** True when the input is a single github.com link (checked as a skill folder). */
export function isGithubSkillLink(text: string): boolean {
  return /^https:\/\/(?:www\.)?github\.com\/[^\s]+$/i.test(text.trim());
}

/** A link that reopens this page and runs the same scan, or null when too long for a URL. */
export function shareLinkFor(origin: string, text: string): string | null {
  const url = `${origin}/?prompt=${encodeURIComponent(text)}&scan=1`;
  return url.length <= 6000 ? url : null;
}
