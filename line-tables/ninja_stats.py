# Summarise one WebKit build dir: where the time went (from .ninja_log) and output sizes.
import json, os, sys
from pathlib import Path

root = Path(sys.argv[1]); label = sys.argv[2]
logs = list(root.rglob('.ninja_log'))
entries = {}
for log in logs:
    for line in log.read_text(errors='replace').splitlines():
        if line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) < 4:
            continue
        start, end, out = int(parts[0]), int(parts[1]), parts[3]
        entries[(str(log), out)] = (start, end, out)
cat = {'compile': 0, 'link': 0, 'archive': 0, 'other': 0}
count = {k: 0 for k in cat}
slowest_links = []
wall = 0
for start, end, out in entries.values():
    d = end - start
    wall = max(wall, end)
    o = out.lower()
    k = 'compile' if o.endswith(('.obj', '.o')) else 'link' if o.endswith(('.dll', '.exe')) else 'archive' if o.endswith('.lib') else 'other'
    cat[k] += d; count[k] += 1
    if k == 'link':
        slowest_links.append((d, out))
def total(pattern):
    return sum(p.stat().st_size for p in root.rglob(pattern) if p.is_file())
res = {
    'label': label,
    'ninja_wall_s': round(wall / 1000),
    'cpu_s': {k: round(v / 1000) for k, v in cat.items()},
    'count': count,
    'links_s': sorted([(round(d / 1000, 1), Path(o).name) for d, o in slowest_links], reverse=True)[:5],
    'obj_MB': round(total('*.obj') / 2**20),
    'pdb_MB': round(total('*.pdb') / 2**20),
    'dll_exe_MB': round((total('*.dll') + total('*.exe')) / 2**20),
}
print(json.dumps(res))
print(f"::notice title=line-tables {label}::{json.dumps(res)}")
with open(os.environ.get('GITHUB_STEP_SUMMARY', os.devnull), 'a') as f:
    f.write(f"### {label}\n```\n{json.dumps(res, indent=1)}\n```\n")
