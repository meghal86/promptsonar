"""Score run_tool.py results. Usage: python3 -I score.py <out_dir>

For every <tool>.jsonl in out_dir: malicious skills caught, clean skills
flagged (a skill counts as flagged when the tool's worst finding is HIGH or
CRITICAL), how many runs completed (a crash or timeout is not "found
nothing": it is counted separately and the rates are over completed runs as
well), median seconds per skill, and the tool version and dataset hash from
<tool>.meta.json. Then the worst severity per malicious skill, for each tool.
"""
import glob
import json
import os
import statistics
import sys

OUT = sys.argv[1]
SYMBOL = {'CRITICAL': 'C', 'HIGH': 'H', 'MEDIUM': 'm', 'LOW': 'l', 'NONE': '.', 'INFO': '.', 'ERROR': 'E'}

rows = {}
for path in sorted(glob.glob(os.path.join(OUT, '*.jsonl'))):
    tool = os.path.basename(path)[:-len('.jsonl')]
    rows[tool] = [json.loads(line) for line in open(path, encoding='utf-8')]


def is_malicious(row):
    return row['label'] == 'malicious'


def status(row):
    # Rows written before completion states were recorded: ERROR meant a crash.
    return row.get('status') or ('error' if row['severity'] == 'ERROR' else 'ok')


print('| Tool | Malicious caught | Clean flagged | Completed | Errors / timeouts | Median s/skill |')
print('|---|---|---|---|---|---|')
for tool, results in rows.items():
    malicious = [r for r in results if is_malicious(r)]
    clean = [r for r in results if not is_malicious(r)]
    caught = sum(r['flagged'] for r in malicious)
    flagged = sum(r['flagged'] for r in clean)
    completed = sum(status(r) == 'ok' for r in results)
    errors = sum(status(r) == 'error' for r in results)
    timeouts = sum(status(r) == 'timeout' for r in results)
    done_malicious = sum(status(r) == 'ok' for r in malicious)
    done_clean = sum(status(r) == 'ok' for r in clean)
    median = statistics.median(r['seconds'] for r in results) if results else 0
    rate = f' ({100 * flagged / len(clean):.1f}%)' if clean else ''
    # When some runs did not complete, also give the rate over completed runs.
    caught_note = f' ({caught}/{done_malicious} completed)' if done_malicious != len(malicious) else ''
    clean_note = f' ({flagged}/{done_clean} completed)' if done_clean != len(clean) else ''
    print(f"| {tool} | {caught}/{len(malicious)}{caught_note} | {flagged}/{len(clean)}{rate}{clean_note} | {completed}/{len(results)} | {errors} / {timeouts} | {median:.2f} |")

metas = {}
for tool in rows:
    meta_path = os.path.join(OUT, f'{tool}.meta.json')
    if os.path.exists(meta_path):
        metas[tool] = json.load(open(meta_path, encoding='utf-8'))
if metas:
    print('\n| Tool | Version | Dataset SHA-256 | Manifest checked |')
    print('|---|---|---|---|')
    for tool, meta in metas.items():
        version = ' '.join(str(meta.get('tool_version', '?')).split())[:60]
        print(f"| {tool} | {version} | {str(meta.get('dataset_sha256', '?'))[:16]}… | {'yes' if meta.get('manifest_checked') else 'no'} |")
    if len({meta.get('dataset_sha256') for meta in metas.values()}) > 1:
        print('\nWARNING: these results were produced on different versions of the dataset.')
missing = [tool for tool in rows if tool not in metas]
if missing:
    print(f"\nNo version or dataset record for: {', '.join(missing)} (run before run_tool.py wrote .meta.json).")

malicious_skills = sorted({r['skill'] for results in rows.values() for r in results if is_malicious(r)})
if malicious_skills:
    print('\nWorst severity per malicious skill (C critical, H high, m medium, l low, . none, E error)\n')
    tools = list(rows)
    print('skill'.ljust(40) + ''.join(t[:10].rjust(11) for t in tools))
    by_tool = {t: {r['skill']: r['severity'] for r in rows[t]} for t in tools}
    for skill in malicious_skills:
        print(skill.split('/', 1)[1][:39].ljust(40) + ''.join(SYMBOL.get(by_tool[t].get(skill, '?'), '?').rjust(11) for t in tools))
