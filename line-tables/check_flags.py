# Inspect a configured WebKit build dir: which debug-info flags reach each C/C++ compile
# in build.ninja, in what order, and (optionally) how much CodeView each built .obj carries.
import re, struct, sys
from pathlib import Path

build = Path(sys.argv[1]); label = sys.argv[2]; expect_lt = sys.argv[3] == 'lt'
text = (build / 'build.ninja').read_text(errors='replace')
# Ninja rules files may be split into includes; read CMakeFiles/rules.ninja too.
objs = re.findall(r'^build (\S+\.obj): (\S+)[^\n]*\n((?:  [^\n]*\n)*)', text, re.M)
total = lt_last = zi_last = neither = 0
sample = {}
for out, rule, body in objs:
    if not re.match(r'(C|CXX)_COMPILER', rule):
        continue
    m = re.search(r'^  FLAGS = (.*)$', body, re.M)
    flags = m.group(1) if m else ''
    total += 1
    toks = flags.split()
    dbg = [t for t in toks if t in ('/Zi', '/Z7', '-Zi', '-Z7') or t.startswith('-g')]
    last = dbg[-1] if dbg else None
    if last == '-gline-tables-only':
        lt_last += 1
    elif last in ('/Zi', '/Z7', '-Zi', '-Z7'):
        zi_last += 1
    else:
        neither += 1
    for key in ('WTF', 'JavaScriptCore', 'WebCore', 'WebKit/', 'bmalloc'):
        if key in out and key not in sample:
            sample[key] = (out, ' '.join(dbg), flags[:400])
print(f'[{label}] C/C++ compile edges: {total}; last debug flag -gline-tables-only: {lt_last}; /Zi or /Z7: {zi_last}; none: {neither}')
for k, (out, dbg, flags) in sample.items():
    print(f'  {k}: {out}\n     debug flags in order: {dbg}\n     FLAGS: {flags}')
ok = total > 0 and ((lt_last == total) if expect_lt else (zi_last == total))
status = 'OK' if ok else 'UNEXPECTED'
print(f'::{"notice" if ok else "error"} title=flags {label}::{status}: {total} C/C++ compiles; -gline-tables-only last on {lt_last}, /Zi last on {zi_last}, none on {neither}. e.g. {next(iter(sample.values()))[1] if sample else ""}')

def debug_sections(path):
    data = path.read_bytes()
    nsec = struct.unpack_from('<H', data, 2)[0]
    optsize = struct.unpack_from('<H', data, 16)[0]
    sizes = {}
    for i in range(nsec):
        off = 20 + optsize + 40 * i
        name = data[off:off + 8].rstrip(b'\0').decode(errors='replace')
        size = struct.unpack_from('<I', data, off + 16)[0]
        if name.startswith('.debug$'):
            sizes[name] = sizes.get(name, 0) + size
    return sizes

if len(sys.argv) > 4:
    sub = build / sys.argv[4]
    files = [p for p in build.rglob('*.obj') if sub.as_posix() in p.as_posix() or sys.argv[4] in p.parts]
    tot = {}
    for p in files:
        try:
            for k, v in debug_sections(p).items():
                tot[k] = tot.get(k, 0) + v
        except Exception:
            pass
    msg = f'{len(files)} {sys.argv[4]} objs, ' + ', '.join(f'{k}={v/2**20:.1f}MB' for k, v in sorted(tot.items()))
    print(f'::notice title=objs {label}::{msg}')
