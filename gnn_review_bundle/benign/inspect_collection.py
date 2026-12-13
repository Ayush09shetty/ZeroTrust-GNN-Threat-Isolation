#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path

p=argparse.ArgumentParser()
p.add_argument('collection',type=Path)
a=p.parse_args(); root=a.collection
summary=json.loads((root/'summary.json').read_text())
print('Sessions reported:',len(summary))
for row in summary:
    print(json.dumps(row,sort_keys=True))
for directory in sorted(root.iterdir()):
    if not directory.is_dir(): continue
    manifest=directory/'SHA256SUMS'
    if not manifest.exists():
        print('MANIFEST MISSING:',directory.name); continue
    count=0; failures=[]
    for line in manifest.read_text().splitlines():
        expected, name=line.split('  ',1)
        file=directory/name
        h=hashlib.sha256()
        try:
            with file.open('rb') as f:
                for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
            if h.hexdigest()!=expected: failures.append(name)
        except OSError: failures.append(name)
        count+=1
    print('CHECKSUM',directory.name,'files',count,'failures',failures)
