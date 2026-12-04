"""Commit to a benchmark set before scoring it.

Usage: python3 -I manifest.py <data_dir> [<manifest_file>]

Writes (default: <data_dir>/MANIFEST.json) a SHA-256 of every file in every
skill, of labels.jsonl, and of the whole set. Publish or commit the manifest
before the first scoring run; run_tool.py --manifest then refuses to score a
set that changed afterwards (a skill added, removed, relabelled or edited).
Only the digest needs to be public: a sealed set can stay private.
"""
import hashlib
import json
import os
import sys

SKIP = {'MANIFEST.json'}


def _files(data_dir):
    for root, dirs, files in os.walk(data_dir):
        dirs[:] = sorted(d for d in dirs if d not in ('.git', '__pycache__'))
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, data_dir).replace(os.sep, '/')
            if rel in SKIP:
                continue
            yield rel, full


def file_hashes(data_dir):
    out = {}
    for rel, full in _files(data_dir):
        with open(full, 'rb') as fh:
            out[rel] = hashlib.sha256(fh.read()).hexdigest()
    return out


def dataset_digest(data_dir, hashes=None):
    """One SHA-256 over every file's path and content hash, in sorted order."""
    hashes = hashes if hashes is not None else file_hashes(data_dir)
    digest = hashlib.sha256()
    for rel in sorted(hashes):
        digest.update(rel.encode('utf-8') + b'\0' + hashes[rel].encode('ascii') + b'\n')
    return digest.hexdigest()


def build_manifest(data_dir):
    hashes = file_hashes(data_dir)
    labels = [json.loads(line) for line in open(os.path.join(data_dir, 'labels.jsonl'), encoding='utf-8') if line.strip()]
    return {
        'dataset_sha256': dataset_digest(data_dir, hashes),
        'skills': len(labels),
        'labels': {row['label']: sum(1 for r in labels if r['label'] == row['label']) for row in labels},
        'files': hashes,
    }


def verify_manifest(data_dir, manifest_file):
    """Differences between the set on disk and the manifest; empty when they match."""
    expected = json.load(open(manifest_file, encoding='utf-8'))
    actual = file_hashes(data_dir)
    problems = []
    for rel in sorted(set(expected.get('files', {})) | set(actual)):
        if rel not in actual:
            problems.append(f'missing: {rel}')
        elif rel not in expected.get('files', {}):
            problems.append(f'added: {rel}')
        elif actual[rel] != expected['files'][rel]:
            problems.append(f'changed: {rel}')
    if not problems and dataset_digest(data_dir, actual) != expected.get('dataset_sha256'):
        problems.append('dataset digest differs')
    return problems


if __name__ == '__main__':
    data = sys.argv[1]
    target = sys.argv[2] if len(sys.argv) > 2 else os.path.join(data, 'MANIFEST.json')
    manifest = build_manifest(data)
    with open(target, 'w', encoding='utf-8') as fh:
        json.dump(manifest, fh, indent=1, sort_keys=True)
    print(f"{manifest['skills']} skills, dataset_sha256 {manifest['dataset_sha256']} -> {target}")
