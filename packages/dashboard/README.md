# PromptSonar web

The site at https://promptsonar.vercel.app: paste a prompt, a `SKILL.md` or a
GitHub link to a skill and see what it can reach. It runs the same engine as the
CLI on the server; submitted text is not stored.

```bash
npm ci && npm run build                       # from the repository root
npm run dev --workspace packages/dashboard    # http://localhost:3000
```

No environment variables are needed. `GITHUB_TOKEN` (optional) raises the rate
limit for GitHub links; only public repositories are read.
