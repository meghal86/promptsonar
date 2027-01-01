import { NextResponse } from 'next/server';
import { crossFileFindings, evaluateArtifactText, loadCodeCapabilityGrammars } from '@promptsonar/core';
import { browserSkillFiles, fetchGithubSkillFiles, GithubSkillError, parseGithubSkillUrl, type GithubSkillFile } from '@/lib/githubSkill';
import { scoreSkillFiles } from '@/lib/skillUrlScan';

// Check a public skill folder by its GitHub link: same rules as the CLI's
// audit-skills, no account, nothing stored.
export async function POST(request: Request) {
  try {
    const body = await request.json().catch(() => ({}));
    if (typeof body?.url !== 'string' || body.url.length > 500) {
      return NextResponse.json({ error: 'Send {"url": "https://github.com/owner/repo/tree/main/path"}' }, { status: 400 });
    }
    const source = parseGithubSkillUrl(body.url);
    if ('error' in source) return NextResponse.json({ error: source.error }, { status: 400 });
    let fetched: { files: GithubSkillFile[]; truncated: boolean };
    if (body.files !== undefined) {
      const files = browserSkillFiles(body.files);
      if (!files) return NextResponse.json({ error: 'Too many or too large files.' }, { status: 413 });
      fetched = { files, truncated: body.truncated === true };
    } else {
      fetched = await fetchGithubSkillFiles(source, fetch as any, process.env.GITHUB_TOKEN);
    }
    const { files, truncated } = fetched;
    await loadCodeCapabilityGrammars();
    const result = scoreSkillFiles(files, evaluateArtifactText, crossFileFindings(files));
    return NextResponse.json({
      ...result,
      source: { ...source, url: body.url },
      files: files.map(file => file.path),
      truncated,
      mode: 'github-link',
    });
  } catch (err: any) {
    if (err instanceof GithubSkillError) return NextResponse.json({ error: err.message }, { status: err.status });
    console.error('[skill-url] error:', err);
    return NextResponse.json({ error: 'Could not check that link.' }, { status: 500 });
  }
}
