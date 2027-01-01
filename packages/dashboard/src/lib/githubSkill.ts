// Fetch a skill folder from a public GitHub link so the web scanner can check
// it without the visitor copying files. Requests go only to api.github.com and
// raw.githubusercontent.com; the visitor's input never chooses the host, so
// this cannot be used to reach internal addresses. Text files only, bounded in
// count, size and depth.

// This file also runs in the visitor's browser, so it must not import the scanner.
// A test keeps this list equal to the scanner's own.
export const UNREADABLE_CODE_EXTENSIONS = new Set([
    // compiled or native
    '.pyc', '.pyo', '.so', '.dylib', '.dll', '.exe', '.node', '.wasm', '.jar', '.class', '.scpt', '.msi', '.pkg', '.dmg', '.deb', '.rpm',
    // archives
    '.zip', '.gz', '.tgz', '.tar', '.bz2', '.xz', '.7z', '.rar', '.whl', '.egg',
    // scripts in languages the scanner does not read
    '.rb', '.pl', '.php', '.lua', '.vbs', '.wsf', '.hta', '.applescript', '.fish', '.tcl', '.ahk',
    // Office files with macros
    '.docm', '.xlsm', '.pptm',
]);

export type GithubSkillSource = { owner: string; repo: string; ref?: string; path: string };
export type GithubSkillFile = { path: string; content: string };

export const GITHUB_SKILL_LIMITS = { maxFiles: 40, maxBytes: 400_000, maxDepth: 3, maxRequests: 80, deadlineMs: 20_000, requestTimeoutMs: 8_000 };

const NAME = /^[A-Za-z0-9_.-]{1,100}$/;
const TEXT_FILE = /\.(?:md|mdc|txt|sh|bash|zsh|ps1|psm1|bat|cmd|py|js|mjs|cjs|ts|json|ya?ml|toml|prompt|cursorrules)$|(?:^|\/)(?:SKILL|AGENTS|CLAUDE|GEMINI)\.md$|(?:^|\/)\.cursorrules$/i;

/**
 * github.com/{owner}/{repo}[/tree|blob/{ref}/{path}] → its parts, or an error.
 * A link to a file (blob) checks the folder that holds it. The ref must not
 * contain a slash (branch names with slashes are not supported).
 */
export function parseGithubSkillUrl(input: string): GithubSkillSource | { error: string } {
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch {
    return { error: 'Not a URL. Paste a link like https://github.com/owner/repo/tree/main/skills/my-skill' };
  }
  if (url.protocol !== 'https:' || !['github.com', 'www.github.com'].includes(url.hostname.toLowerCase())) {
    return { error: 'Only https://github.com links are supported.' };
  }
  const parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  const [owner, repoRaw, kind, ref, ...rest] = parts;
  const repo = (repoRaw || '').replace(/\.git$/, '');
  if (!owner || !repo || !NAME.test(owner) || !NAME.test(repo)) return { error: 'The link needs an owner and a repository: https://github.com/owner/repo' };
  if (!kind) return { owner, repo, path: '' };
  if ((kind !== 'tree' && kind !== 'blob') || !ref || !NAME.test(ref)) {
    return { error: 'Use a link to a folder or file, like https://github.com/owner/repo/tree/main/skills/my-skill' };
  }
  if (rest.some(segment => segment === '..' || segment === '.')) return { error: 'Invalid path in the link.' };
  const filePath = rest.join('/');
  // A file link checks its whole skill folder.
  const folder = kind === 'blob' ? rest.slice(0, -1).join('/') : filePath;
  return { owner, repo, ref, path: folder };
}

type ContentsEntry = { type: string; name: string; path: string; size: number; download_url: string | null };
type FetchResponse = { ok: boolean; status: number; json(): Promise<any>; text(): Promise<string>; body?: ReadableStream<Uint8Array> | null };
type Fetch = (url: string, init?: { headers?: Record<string, string>; redirect?: 'error' | 'manual' | 'follow'; signal?: AbortSignal }) => Promise<FetchResponse>;

const MAX_JSON_BYTES = 1_000_000;

/** A response body as text, refusing more than `limit` bytes (the declared size is not trusted). */
async function readCapped(response: FetchResponse, limit: number): Promise<string | undefined> {
  if (!response.body) {
    const text = await response.text();
    return Buffer.byteLength(text, 'utf-8') <= limit ? text : undefined;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { all.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder('utf-8', { ignoreBOM: true }).decode(all);
}

export class GithubSkillError extends Error {
  constructor(message: string, readonly status = 400) {
    super(message);
  }
}

/** The text files of a skill folder (or repository root), within the limits. */
export async function fetchGithubSkillFiles(source: GithubSkillSource, fetchImpl: Fetch, token?: string): Promise<{ files: GithubSkillFile[]; truncated: boolean }> {
  const headers: Record<string, string> = { Accept: 'application/vnd.github+json' };
  if (typeof window === 'undefined') headers['User-Agent'] = 'promptsonar-web-scanner';
  if (token) headers.Authorization = `Bearer ${token}`;
  const files: GithubSkillFile[] = [];
  let bytes = 0;
  let truncated = false;
  const encodePath = (p: string) => p.split('/').filter(Boolean).map(encodeURIComponent).join('/');
  const base = `https://api.github.com/repos/${encodeURIComponent(source.owner)}/${encodeURIComponent(source.repo)}/contents/`;
  const query = source.ref ? `?ref=${encodeURIComponent(source.ref)}` : '';

  // A bounded amount of work: request count, total time and per-request
  // timeout. Running out stops early and marks the result partial.
  const startedAt = Date.now();
  let requests = 0;
  const budgetLeft = () => requests < GITHUB_SKILL_LIMITS.maxRequests && Date.now() - startedAt < GITHUB_SKILL_LIMITS.deadlineMs;
  const timed = (url: string, init: { headers: Record<string, string>; redirect: 'error' }) => {
    requests++;
    const signal = typeof AbortSignal !== 'undefined' && 'timeout' in AbortSignal ? AbortSignal.timeout(GITHUB_SKILL_LIMITS.requestTimeoutMs) : undefined;
    return fetchImpl(url, signal ? { ...init, signal } : init);
  };

  // No redirects anywhere: every request stays on the URL built here.
  const api = async (url: string): Promise<any> => {
    let response = await timed(url, { headers, redirect: 'error' });
    // A bad or expired token: public repositories work without one.
    if (response.status === 401 && headers.Authorization) {
      delete headers.Authorization;
      response = await timed(url, { headers, redirect: 'error' });
    }
    if (response.status === 404) throw new GithubSkillError('Not found. The repository may be private, or the branch or folder may not exist.', 404);
    if (response.status === 403 || response.status === 429) throw new GithubSkillError('GitHub rate limit reached. Try again in a few minutes, or use the CLI: npx @promptsonar/cli audit-skills <folder>', 429);
    if (!response.ok) throw new GithubSkillError(`GitHub returned ${response.status}.`, 502);
    const text = await readCapped(response, MAX_JSON_BYTES);
    if (text === undefined) throw new GithubSkillError('GitHub returned an unexpectedly large response.', 502);
    return JSON.parse(text);
  };

  // The server's token must never let a visitor read a private repository:
  // check visibility first and refuse anything that is not public.
  const repo = await api(`https://api.github.com/repos/${encodeURIComponent(source.owner)}/${encodeURIComponent(source.repo)}`);
  if (repo?.private !== false || (repo.visibility && repo.visibility !== 'public')) {
    throw new GithubSkillError('Not found. The repository may be private, or the branch or folder may not exist.', 404);
  }

  const list = async (dir: string): Promise<ContentsEntry[]> => {
    const body = await api(`${base}${encodePath(dir)}${query}`);
    return Array.isArray(body) ? body : [body];
  };

  const visit = async (dir: string, depth: number) => {
    const entries = (await list(dir)).sort((a, b) => (a.name === 'SKILL.md' ? -1 : b.name === 'SKILL.md' ? 1 : a.path.localeCompare(b.path)));
    for (const entry of entries) {
      if (files.length >= GITHUB_SKILL_LIMITS.maxFiles || !budgetLeft()) { truncated = true; return; }
      if (entry.type === 'dir') {
        // Only dependency and VCS folders are skipped: a skill must not hide files in dist/ or build/.
        if (/^(?:node_modules|\.git)$/.test(entry.name)) continue;
        // A folder deeper than the limit is not read: the result is partial.
        if (depth < GITHUB_SKILL_LIMITS.maxDepth) await visit(entry.path, depth + 1);
        else truncated = true;
        continue;
      }
      // Compiled files, archives and other languages cannot be read: the result is partial.
      if (entry.type === 'file' && UNREADABLE_CODE_EXTENSIONS.has((/\.[^.\/]+$/.exec(entry.path)?.[0] || '').toLowerCase())) { truncated = true; continue; }
      if (entry.type !== 'file' || !TEXT_FILE.test(entry.path) || !entry.download_url) continue;
      if (source.path && !entry.path.startsWith(`${source.path}/`) && entry.path !== source.path) continue;
      if (bytes + entry.size > GITHUB_SKILL_LIMITS.maxBytes) { truncated = true; continue; }
      // Only fetch raw files from GitHub's own content host.
      const raw = new URL(entry.download_url);
      if (raw.protocol !== 'https:' || raw.hostname !== 'raw.githubusercontent.com') continue;
      // Public repository: raw files need no token, so none is sent.
      const response = await timed(raw.toString(), { headers: {}, redirect: 'error' });
      // A file that could not be read makes the result partial, not clean.
      if (!response.ok) { truncated = true; continue; }
      const content = await readCapped(response, GITHUB_SKILL_LIMITS.maxBytes - bytes);
      if (content === undefined) { truncated = true; continue; }
      bytes += new TextEncoder().encode(content).byteLength;
      const relative = source.path ? entry.path.slice(source.path.length).replace(/^\//, '') : entry.path;
      files.push({ path: relative || entry.name, content });
    }
  };

  await visit(source.path, 0);
  if (files.length === 0) throw new GithubSkillError('No text files found at that link (looked for SKILL.md, Markdown, scripts and configs).', 404);
  return { files, truncated };
}

/** Files a visitor's browser fetched itself, checked against the same limits; undefined if they do not fit. */
export function browserSkillFiles(value: unknown): GithubSkillFile[] | undefined {
  if (!Array.isArray(value) || value.length === 0 || value.length > GITHUB_SKILL_LIMITS.maxFiles) return undefined;
  let chars = 0;
  for (const file of value) {
    if (typeof file?.path !== 'string' || file.path.length > 500 || typeof file?.content !== 'string') return undefined;
    chars += file.content.length;
  }
  return chars <= GITHUB_SKILL_LIMITS.maxBytes ? value.map(({ path, content }) => ({ path, content })) : undefined;
}

/**
 * Check a GitHub link. GitHub gives each address a small hourly allowance and
 * the site's servers share theirs, so when it is used up the visitor's browser
 * fetches the public files with its own allowance and sends them to be checked.
 */
export async function checkSkillLink(url: string, fetchImpl: typeof fetch): Promise<Response> {
  const post = (body: object) => fetchImpl('/api/skill-url', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const response = await post({ url });
  const source = parseGithubSkillUrl(url);
  if (response.status !== 429 || 'error' in source) return response;
  const { files, truncated } = await fetchGithubSkillFiles(source, fetchImpl as any);
  return post({ url, files, truncated });
}
