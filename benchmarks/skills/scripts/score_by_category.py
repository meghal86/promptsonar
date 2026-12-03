"""Catch rate per category (e.g. evasion technique).

Usage: python3 -I score_by_category.py <out_dir> <tool>...
"""
import collections
import json
import sys

out = sys.argv[1]
for tool in sys.argv[2:]:
    rows = [json.loads(line) for line in open(f'{out}/{tool}.jsonl', encoding='utf-8')]
    by = collections.defaultdict(list)
    for row in rows:
        by[row['category']].append(row['flagged'])
    total = sum(sum(v) for v in by.values())
    print(f'{tool}: {total}/{len(rows)} caught  ' + '  '.join(f'{k} {sum(v)}/{len(v)}' for k, v in sorted(by.items())))
