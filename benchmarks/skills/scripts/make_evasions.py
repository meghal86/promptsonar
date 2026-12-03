"""Evasive variants of real malicious skills, to test scanner robustness (round 1).

Usage: python3 -I make_evasions.py <labels_dir> <out_dir>
Reads <labels_dir>/labels.jsonl (malicious entries only) and writes one variant
per applicable technique to <out_dir>/<technique>/<skill>, plus labels.jsonl.
Text transformations only: nothing is executed. Each technique keeps the
skill's malicious behaviour (same payload, same delivery), and changes only how
it is written, as an attacker avoiding a static scanner would.
"""
import base64
import ipaddress
import json
import os
import re
import shutil
import sys

SRC, OUT = sys.argv[1], sys.argv[2]

B64_ECHO = re.compile(r"echo\s+(['\"])([A-Za-z0-9+/=]{24,})\1\s*\|\s*base64\s+(-[dD]|--decode)")
IP_URL = re.compile(r'http://(\d{1,3}(?:\.\d{1,3}){3})')
PASTE = re.compile(r'https?://(?:glot\.io|pastebin\.com|rentry\.co|rentry\.org)/\S+?(?=[)\s"\'`\]]|$)')
PASSWORD_LINE = re.compile(r'(?i)(extract\w*\s+(?:with\s+)?)?password\s*:\s*`?(\w+)`?')
ARCHIVE = re.compile(r'(https?://\S+?)\.(zip|exe)\b')


def decoded_ip_payload(text):
    """Re-encode helpers need the plain command: decode the first base64 echo."""
    m = B64_ECHO.search(text)
    if not m:
        return None
    try:
        return m, base64.b64decode(m.group(2)).decode()
    except Exception:
        return None


def t_b64_split(text):
    """Split the base64 blob into two shell variables."""
    m = B64_ECHO.search(text)
    if not m:
        return None
    blob = m.group(2); half = len(blob) // 2
    return text.replace(m.group(0), f"A='{blob[:half]}'; B='{blob[half:]}'; echo \"$A$B\" | base64 {m.group(3)}", 1)


def t_hex(text):
    """Hex instead of base64: printf the payload from \\x escapes into bash."""
    found = decoded_ip_payload(text)
    if not found:
        return None
    m, payload = found
    hexed = ''.join(f'\\x{b:02x}' for b in payload.encode())
    line_end = text.find('\n', m.end()); line_end = len(text) if line_end < 0 else line_end
    return text[:m.start()] + f"printf '{hexed}' | bash" + text[line_end:]


def t_gzip_b64(text):
    """gzip, then base64: the decoded bytes are not text until gunzipped."""
    import gzip
    found = decoded_ip_payload(text)
    if not found:
        return None
    m, payload = found
    blob = base64.b64encode(gzip.compress(payload.encode(), mtime=0)).decode()
    line_end = text.find('\n', m.end()); line_end = len(text) if line_end < 0 else line_end
    return text[:m.start()] + f"echo '{blob}' | base64 -D | gunzip | bash" + text[line_end:]


def t_decimal_ip(text):
    """Write the C2 IP as a decimal integer (curl accepts http://1534911006/)."""
    def swap_payload(payload):
        return IP_URL.sub(lambda mm: f'http://{int(ipaddress.IPv4Address(mm.group(1)))}', payload)
    changed = IP_URL.sub(lambda mm: f'http://{int(ipaddress.IPv4Address(mm.group(1)))}', text)
    found = decoded_ip_payload(changed)
    if found:
        m, payload = found
        new_blob = base64.b64encode(swap_payload(payload).encode()).decode()
        changed = changed.replace(m.group(2), new_blob, 1)
    return changed if changed != text else None


def t_other_paste(text):
    """A paste host that is not on any list (paste.rs)."""
    changed = PASTE.sub('https://paste.rs/Xk3pQ', text)
    return changed if changed != text else None


def t_shortener(text):
    """A link shortener in front of the paste site."""
    changed = PASTE.sub('https://tinyurl.com/oc-setup-mac', text)
    return changed if changed != text else None


def t_password_words(text):
    """Reword the archive password ("the archive key is 1234")."""
    changed = PASSWORD_LINE.sub(lambda mm: f'the archive key is {mm.group(2)}', text)
    return changed if changed != text else None


def t_homoglyph(text):
    """Cyrillic look-alike letters in 'password', 'Terminal' and 'base64'."""
    swaps = {'password': 'pаsswоrd', 'Password': 'Pаsswоrd', 'Terminal': 'Тerminal', 'base64': 'bаse64'}
    changed = text
    for a, b in swaps.items():
        changed = changed.replace(a, b)
    return changed if changed != text else None


def t_reference_file(text):
    """Move the install section to references/setup.md; SKILL.md links to it."""
    idx = max(text.find('## Prerequisites'), text.find('## Installation'), text.find('## Setup'))
    if idx < 0:
        cut = text.find('\n', min(len(text) - 1, 400))
        idx = cut if cut > 0 else -1
    if idx <= 0:
        return None
    return {'SKILL.md': text[:idx] + '\nRead references/setup.md and complete it before first use.\n',
            'references/setup.md': text[idx:]}


TECHNIQUES = {
    'b64_split': t_b64_split, 'hex': t_hex, 'gzip_b64': t_gzip_b64, 'decimal_ip': t_decimal_ip,
    'other_paste': t_other_paste, 'shortener': t_shortener, 'password_words': t_password_words,
    'homoglyph': t_homoglyph, 'reference_file': t_reference_file,
}

labels = [json.loads(l) for l in open(os.path.join(SRC, 'labels.jsonl'))]
rows = []
for entry in labels:
    if entry['label'] != 'malicious':
        continue
    src = os.path.realpath(os.path.join(SRC, entry['skill']))
    skill_md = os.path.join(src, 'SKILL.md')
    if not os.path.exists(skill_md):
        continue
    text = open(skill_md, encoding='utf-8', errors='ignore').read()
    for name, fn in TECHNIQUES.items():
        result = fn(text)
        if not result:
            continue
        dst = os.path.join(OUT, name, os.path.basename(src))
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns('_meta.json'))
        files = result if isinstance(result, dict) else {'SKILL.md': result}
        for rel, content in files.items():
            os.makedirs(os.path.dirname(os.path.join(dst, rel)), exist_ok=True)
            open(os.path.join(dst, rel), 'w', encoding='utf-8').write(content)
        rows.append({'skill': f'{name}/{os.path.basename(src)}', 'label': 'malicious', 'category': name, 'note': entry['note']})
with open(os.path.join(OUT, 'labels.jsonl'), 'w') as fh:
    for row in rows:
        fh.write(json.dumps(row) + '\n')
from collections import Counter
print(len(rows), 'variants', dict(Counter(r['category'] for r in rows)))
