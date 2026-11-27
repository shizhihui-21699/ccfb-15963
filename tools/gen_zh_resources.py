#!/usr/bin/env python3
"""Compile Chinese language resources from OpenCC / pinyin-data / jieba into
compact gzip TSVs consumed by the Java analyzer. Read-only over DOWNLOADS."""
import gzip, io, os, re, sys, unicodedata, ast

SRC = sys.argv[1]          # directory with downloaded dictionaries
OUT = sys.argv[2]          # output resources directory
os.makedirs(OUT, exist_ok=True)

def toneless(p):
    p = p.strip().replace('ü', 'v').replace('Ü', 'v')
    p = p.replace('ǖ','v').replace('ǘ','v').replace('ǚ','v').replace('ǜ','v')
    d = unicodedata.normalize('NFD', p)
    d = ''.join(c for c in d if not unicodedata.combining(c))
    return d.lower()

def write_gz(name, lines):
    raw = ''.join(lines).encode('utf-8')
    path = os.path.join(OUT, name)
    with open(path, 'wb') as out:
        with gzip.GzipFile(filename='', mode='wb', fileobj=out, compresslevel=9, mtime=0) as f:
            f.write(raw)
    print(f'{name}: raw={len(raw)/1024:.0f}KB gz={os.path.getsize(path)/1024:.0f}KB lines={len(lines)}')

# ---- pinyin: char -> up to 4 toneless readings, first = most common ----
py = []
for line in open(os.path.join(SRC, 'pinyin.txt'), encoding='utf-8'):
    line = line.split('#')[0].strip()
    if not line.startswith('U+'):
        continue
    cp_s, readings = line.split(':', 1)
    cp = int(cp_s[2:], 16)
    if not (0x3400 <= cp <= 0x4DBF or 0x4E00 <= cp <= 0x9FFF
            or 0xF900 <= cp <= 0xFAFF or cp == 0x3007):
        continue
    rs = []
    for r in readings.split(','):
        r = toneless(r)
        if r and r not in rs:
            rs.append(r)
    if rs:
        py.append(f'{chr(cp)}\t{" ".join(rs[:4])}\n')
write_gz('zh-pinyin.tsv.gz', py)

# ---- traditional -> simplified, chars and phrases (first target only) ----
def load_t2s(fn):
    m = {}
    for line in open(os.path.join(SRC, fn), encoding='utf-8'):
        if line.startswith('#') or '\t' not in line:
            continue
        k, v = line.rstrip('\n').split('\t', 1)
        vals = [x for x in v.split(' ') if x]
        if not vals:
            continue
        # prefer a target different from key; OpenCC lists identity first sometimes
        tgt = next((x for x in vals if x != k), vals[0])
        if tgt != k:
            m[k] = tgt
    return m

tc = load_t2s('TSCharacters.txt')
tp = load_t2s('TSPhrases.txt')
write_gz('zh-t2s-chars.tsv.gz', [f'{k}\t{v}\n' for k, v in sorted(tc.items())])
write_gz('zh-t2s-phrases.tsv.gz', [f'{k}\t{v}\n' for k, v in sorted(tp.items())])

# ---- segmentation lexicon from jieba (CJK words, freq >= 20) ----
MIN_FREQ = 20
lex = []
for line in open(os.path.join(SRC, 'dict.txt'), encoding='utf-8'):
    p = line.rstrip('\n').split(' ')
    if len(p) < 2:
        continue
    w, f = p[0], p[1]
    if not re.fullmatch(r'[㐀-䶿一-鿿]+', w):
        continue
    try:
        f = int(f)
    except ValueError:
        continue
    if f >= MIN_FREQ:
        lex.append(f'{w}\t{f}\n')
write_gz('zh-lexicon.tsv.gz', lex)

# ---- HMM emission tables (B/M/E/S) for unknown-word segmentation ----
src = open(os.path.join(SRC, 'prob_emit.py'), encoding='utf-8').read()
m = re.search(r'P\s*=\s*(\{.*\})', src, re.S)
emit = ast.literal_eval(m.group(1))
chars = set()
for st in emit.values():
    chars.update(st.keys())
NEG = -99.0
lines = []
for ch in sorted(chars):
    row = [ch]
    for st in ('B', 'M', 'E', 'S'):
        v = emit.get(st, {}).get(ch, NEG)
        row.append(f'{max(v, NEG):.2f}')
    lines.append('\t'.join(row) + '\n')
write_gz('zh-hmm-emit.tsv.gz', lines)

# start / transition constants are tiny: emit as one properties-style file
start = {'B': -0.26268660809250016, 'E': -3.14e100, 'M': -3.14e100, 'S': -1.4652633398537678}
trans = {'B': {'E': -0.510825623765990, 'M': -0.916290731874155},
         'E': {'B': -0.5897149736854513, 'S': -0.8085250474669937},
         'M': {'E': -0.33344856811948514, 'M': -1.2603623820268226},
         'S': {'B': -0.7211965654669841, 'S': -0.6658631448798212}}
with open(os.path.join(OUT, 'zh-hmm-params.tsv'), 'w', encoding='utf-8') as f:
    f.write('# state\tstart\tB\tM\tE\tS transitions\n')
    for st in ('B', 'M', 'E', 'S'):
        f.write(f'S\t{st}\t{max(start[st], NEG):.2f}\n')
    for a, d in trans.items():
        for b, v in d.items():
            f.write(f'T\t{a}\t{b}\t{v:.3f}\n')
print('zh-hmm-params.tsv written')
