# xray-my-agent

**What have you told your AI agent to do?**

```bash
npx xray-my-agent
```

```text
  YOUR AI AGENT, X-RAYED

  It has 177,181 words of instructions installed. That's longer than The Hobbit.
  Reading all of it would take you about 12 hours.

         50  skills installed
         25  can run commands on your computer
          5  go online
         10  mention passwords or API keys
     79,291  lines of code came with them

  Your type: The Skeleton Key
  It can run things, it goes online, and it knows about your keys.
```

(A real result, from a cloud coding agent.)

Skills run with your permissions, and hardly anyone reads them. This adds yours
up, checks them for known-bad patterns, and gives you a card to share.

- **Private.** It runs on your computer and uploads nothing. The card link holds
  only the counts: no skill names, no findings.
- **Works with** Claude Code, Codex, Gemini, Cursor, Copilot, OpenCode, OpenClaw
  and Hermes skills.
- **Check one before installing it:** `npx xray-my-agent ./downloaded-skill`

Words are counted in each `SKILL.md` and the files it sends the agent to, not the
rest of the folder. "Can run commands" means the skill brings code or shell commands, or asks for a
shell. "Go online" and "mention" are found by searching its text and code. None of
these is bad by itself.

The safety check is [PromptSonar](https://github.com/meghal86/promptsonar), free
and open source. It is static analysis: no known-bad pattern found is not proof
that a skill is safe.
