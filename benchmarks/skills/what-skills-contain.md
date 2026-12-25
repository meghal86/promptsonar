# What 1,010 published agent skills contain

![61% of 1,010 published agent skills contain shell commands or ship code](../../docs/assets/what-skills-contain.png)

People install agent skills the way they install browser extensions: quickly and
unread. We counted what is inside them.

| | All (1,010) | Without the largest collection (833) | Average of the 25 collections |
|---|---|---|---|
| Contain shell commands | 57% | 49% | 56% |
| Ship code files | 28% | 19% | 21% |
| Either of these | **61%** | 54% | 60% |
| Lines of code, when they ship any (median) | 593 | 499 | |
| More than 1,000 lines of code | 93 skills | 35 skills | |
| Minutes to read the text (median) | 8.7 | 6.7 | |

One collection holds 177 of the skills, so the second and third columns show
what changes without it, or when every collection counts the same.

## What this does and does not say

- Containing commands or code is normal and useful. It is **not** a sign that a
  skill is malicious, and we are not saying any of these are.
- It does say that reading a skill before installing it is real work: nine
  minutes of text for the typical one, and often hundreds of lines of code.
- These are well-known public collections, not a random sample of every skill in
  existence. Expect registries that accept anything to look different.

## Method

- Skills from the 25 collections in [`sources/`](sources/) (`heldout`, `fresh`,
  `sealed`, `sealed2`), each pinned to a commit, collected in November and
  December 2026. We took at most about 60 skills from most collections. Skills with
  an identical `SKILL.md` are counted once.
- *Shell commands*: a Markdown file has a code block marked `bash`, `sh`, `shell`,
  `zsh` or `console`. *Code*: any script or source file; blank lines are not
  counted.
- *Reading time*: all Markdown and text files at 238 words a minute.
- Nothing was executed.

Reproduce it:

```bash
cd benchmarks/skills/scripts
for set in heldout fresh sealed sealed2; do
  python3 -I fetch_clean.py ../sources/$set.json /tmp/skills/$set
done
python3 -I describe_skills.py /tmp/skills/heldout /tmp/skills/fresh /tmp/skills/sealed /tmp/skills/sealed2
```
