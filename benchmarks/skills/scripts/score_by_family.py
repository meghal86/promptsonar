"""Recall by family, so near-copies do not inflate a malicious-set score.

Usage: python3 -I score_by_family.py <data_dir> <out_dir> [--threshold 0.5]

Real malicious-skill sets are dominated by a few campaigns that publish the
same skill many times under different names (one MalSkills author has 37).
Counting each copy as a separate catch rewards whatever catches that one
campaign. This groups the malicious skills into families and reports recall
per family as well as per skill.

Two skills are in the same family when their text is near-identical: the
Jaccard similarity of their 5-word shingles (all text files, lower-cased,
digits and URLs masked) is at least the threshold. Families are the
connected groups. The publisher (the part of the name before the first "_")
is shown but not used, since one publisher can run several campaigns.

For each tool: skills caught, families with at least one member caught, and
family-weighted recall (each family counts 1, split evenly over its members).
"""
import glob
import json
import os
import re
import sys

DATA, OUT = sys.argv[1], sys.argv[2]
THRESHOLD = float(sys.argv[sys.argv.index('--threshold') + 1]) if '--threshold' in sys.argv else 0.5
TEXT = re.compile(r'\.(md|txt|py|sh|bash|js|ts|mjs|json|ya?ml|toml|ps1)$', re.I)


def skill_text(skill_dir):
    parts = []
    for root, dirs, files in os.walk(skill_dir):
        dirs.sort()
        for name in sorted(files):
            if TEXT.search(name):
                try:
                    parts.append(open(os.path.join(root, name), encoding='utf-8', errors='replace').read())
                except OSError:
                    pass
    text = '\n'.join(parts).lower()
    text = re.sub(r'https?://\S+', ' URL ', text)
    text = re.sub(r'\d+', '0', text)
    return text


def shingles(text, size=5):
    words = re.findall(r'\w+', text)
    return {' '.join(words[i:i + size]) for i in range(max(1, len(words) - size + 1))}


def families(skills):
    sets = {skill: shingles(skill_text(os.path.join(DATA, skill))) for skill in skills}
    parent = {skill: skill for skill in skills}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    ordered = sorted(skills)
    for i, a in enumerate(ordered):
        for b in ordered[i + 1:]:
            sa, sb = sets[a], sets[b]
            if sa and sb and len(sa & sb) / len(sa | sb) >= THRESHOLD:
                parent[find(a)] = find(b)
    groups = {}
    for skill in ordered:
        groups.setdefault(find(skill), []).append(skill)
    return sorted(groups.values(), key=lambda g: (-len(g), g[0]))


labels = [json.loads(line) for line in open(os.path.join(DATA, 'labels.jsonl'), encoding='utf-8') if line.strip()]
malicious = [row['skill'] for row in labels if row['label'] == 'malicious']
groups = families(malicious)
family_of = {skill: index for index, group in enumerate(groups) for skill in group}

print(f'{len(malicious)} malicious skills in {len(groups)} families (5-word shingles, Jaccard >= {THRESHOLD}).')
print('Largest families: ' + ', '.join(
    f"{len(g)} ({'/'.join(sorted({s.split('/', 1)[1].split('_', 1)[0] for s in g}))})" for g in groups[:6]))
print()
print('| Tool | Skills caught | Families caught (any member) | Family-weighted recall |')
print('|---|---|---|---|')
for path in sorted(glob.glob(os.path.join(OUT, '*.jsonl'))):
    tool = os.path.basename(path)[:-len('.jsonl')]
    flagged = {}
    for line in open(path, encoding='utf-8'):
        row = json.loads(line)
        if row['skill'] in family_of:
            flagged[row['skill']] = bool(row['flagged'])
    if not flagged:
        continue
    caught = sum(flagged.get(s, False) for s in malicious)
    any_caught = sum(any(flagged.get(s, False) for s in g) for g in groups)
    weighted = sum(sum(flagged.get(s, False) for s in g) / len(g) for g in groups)
    print(f'| {tool} | {caught}/{len(malicious)} | {any_caught}/{len(groups)} | {100 * weighted / len(groups):.1f}% |')
