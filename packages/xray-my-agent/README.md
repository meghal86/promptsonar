# xray-my-agent

**What have you told your AI agent to do?**

```bash
npx xray-my-agent
```

```text
  YOUR AI AGENT, X-RAYED

  Every skill installed for the AI agents on this computer, not just this project.
  A skill is a folder of instructions an agent can follow.

  It has 177,181 words of instructions installed. That's longer than The Hobbit.
  Reading all of it would take you about 12 hours.

         50  skills installed
         25  include commands or code to run
          5  mention the web
         10  mention passwords or API keys
     79,291  lines of code came with them

  Your type: The Skeleton Key
  Commands, web access and passwords all come up in its skills.
```

(A real result, from a cloud coding agent.)

Your agent follows these, and hardly anyone reads them. This adds yours
up, checks them for known-bad patterns, and gives you a card to share.

| To scan | Run |
|---|---|
| Every skill installed on this computer, from any folder | `npx xray-my-agent global` (or without `global`) |
| Only the project you are in | `npx xray-my-agent project` |
| A skill you downloaded, before installing it | `npx xray-my-agent ./downloaded-skill` |

- **Private.** It runs on your computer and uploads nothing. The card link holds
  only the counts: no skill names, no findings.
- **Works with** Claude Code, Codex, Gemini, Cursor, Copilot, OpenCode, OpenClaw
  and Hermes skills.

## How it counts

It opens the files and counts. No AI is involved, so the same files always give
the same numbers.

- **Words**: every word in each skill's `SKILL.md` and in the files it sends the
  agent to. Other docs, tests and changelogs in the folder are left out. (Versions
  before 1.6.3 counted them, which could make the total several times too high.)
- **Skills**: an identical `SKILL.md` counts once, wherever it is installed. Two
  different versions of a skill count as two. Plugins you have not installed are
  left out.
- **Include commands or code to run**: there is a shell command or a code file in
  the skill, or it asks for a shell. It does not mean the agent is allowed to run
  it: that depends on your settings.
- **Mention the web**, **mention passwords or API keys**: found by searching the
  text and code for those words and calls. A skill that says "never store
  passwords" counts too.

An agent does not load all of this at once. It sees a short description of each
skill and opens the full text when it picks one. None of these counts is bad by
itself. [Read the code that counts](https://github.com/meghal86/promptsonar/blob/main/packages/cli/src/xray.ts).

## The safety check

The safety check is [PromptSonar](https://github.com/meghal86/promptsonar), free
and open source. It is static analysis: no known-bad pattern found is not proof
that a skill is safe. How often it is wrong, both ways, is
[published with the method](https://github.com/meghal86/promptsonar/blob/main/benchmarks/skills/README.md).
