"""What published agent skills contain: code, shell commands, reading time.

Usage: python3 -I describe_skills.py <data_dir> [<data_dir> ...]

Each data_dir is a set fetched by fetch_clean.py (labels.jsonl + benign/).
Skills with an identical SKILL.md are counted once. Prints totals only, for all
skills, without the largest collection, and as the average of each collection's
rate, so one big collection cannot carry a result. Nothing is executed.
"""
import collections
import hashlib
import json
import os
import re
import statistics
import sys

CODE = re.compile(r'\.(py|js|mjs|cjs|jsx|ts|tsx|sh|bash|zsh|ps1|psm1|bat|cmd|rb|pl|php|go|rs|r|jl)$', re.I)
PROSE = re.compile(r'\.(md|mdx|txt)$', re.I)
SHELL_BLOCK = re.compile(r'^[ \t]*(?:```|~~~)[ \t]*(?:bash|sh|shell|zsh|console)\b', re.I | re.M)
WORDS_PER_MINUTE = 238  # average adult silent reading, English non-fiction (Brysbaert 2019)

skills, seen = [], set()
for data in sys.argv[1:]:
    for line in open(os.path.join(data, 'labels.jsonl'), encoding='utf-8'):
        row = json.loads(line)
        root = os.path.join(data, row['skill'])
        try:
            main = open(os.path.join(root, 'SKILL.md'), encoding='utf-8', errors='replace').read()
        except OSError:
            continue
        digest = hashlib.sha256(main.encode()).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        code_lines, words, shell = 0, 0, False
        for folder, _, names in os.walk(root):
            for name in names:
                if not (CODE.search(name) or PROSE.search(name)):
                    continue
                text = open(os.path.join(folder, name), encoding='utf-8', errors='replace').read()
                if CODE.search(name):
                    code_lines += sum(1 for item in text.split('\n') if item.strip())
                else:
                    words += len(text.split())
                    shell = shell or bool(SHELL_BLOCK.search(text))
        skills.append({'repo': row['note'].split('@')[0], 'code': code_lines, 'words': words, 'shell': shell})


def report(title, rows):
    n = len(rows)
    code = sorted(r['code'] for r in rows if r['code'])
    share = lambda test: f"{sum(map(test, rows))} of {n} ({100 * sum(map(test, rows)) / n:.0f}%)"
    print(f'\n## {title}: {n} skills, {len({r["repo"] for r in rows})} collections')
    print('contain shell commands      ', share(lambda r: r['shell']))
    print('ship code files             ', share(lambda r: r['code'] > 0))
    print('shell commands or code      ', share(lambda r: r['shell'] or r['code'] > 0))
    print('median lines of code (when they ship any)', int(statistics.median(code)))
    print('more than 1,000 lines of code', sum(c > 1000 for c in code))
    print('median minutes to read the text', round(statistics.median(r['words'] for r in rows) / WORDS_PER_MINUTE, 1))
    print('text takes over 10 minutes   ', share(lambda r: r['words'] / WORDS_PER_MINUTE > 10))


report('All', skills)
largest = collections.Counter(r['repo'] for r in skills).most_common(1)[0][0]
report('Without the largest collection', [r for r in skills if r['repo'] != largest])
by_repo = collections.defaultdict(list)
for r in skills:
    by_repo[r['repo']].append(r)
print('\n## Average of the collections\' own rates')
for name, test in [('contain shell commands', lambda r: r['shell']), ('ship code files', lambda r: r['code'] > 0), ('shell commands or code', lambda r: r['shell'] or r['code'] > 0)]:
    print(f"{name}: {100 * statistics.mean(sum(map(test, rows)) / len(rows) for rows in by_repo.values()):.0f}%")
