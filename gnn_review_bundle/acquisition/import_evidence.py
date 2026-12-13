#!/usr/bin/env python3
"""Stage a single existing capture and evidence file without assigning labels."""
import argparse
import hashlib
import json
import shutil
import sys
import uuid
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent.parent
PKG = PROJECT / 'zaso-vm-20261213-v1' / 'Custom' / 'gnn-retraining'

def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pcap',type=Path,required=True)
    p.add_argument('--evidence',type=Path,required=True,help='original independently produced activity evidence')
    p.add_argument('--capture-log',type=Path,required=True,help='original tcpdump/capture log; empty means unavailable')
    p.add_argument('--environment',required=True)
    p.add_argument('--capture-point',required=True)
    p.add_argument('--scenario',required=True,help='description only; not a label')
    a=p.parse_args()
    for path in (a.pcap,a.evidence,a.capture_log):
        if not path.is_file(): p.error(f'File missing: {path}')
    if a.evidence.stat().st_size==0: p.error('Evidence must not be empty')
    if sha(a.pcap)==sha(a.evidence): p.error('PCAP and evidence must differ')
    for text in (a.environment,a.capture_point,a.scenario):
        if not text.strip(): p.error('Environment, capture point and scenario are required')
    pcap_hash=sha(a.pcap)
    duplicates=[]
    history=PROJECT/'zaso-vm-20261213-v1/context/PCAPS.sha256'
    for line in history.read_text().splitlines():
        h,name=line.split(maxsplit=1)
        if h==pcap_hash: duplicates.append('historical/'+name.strip())
    for manifest in (ROOT.parent/'benign'/'review-input').glob('*/capture/*/capture.json'):
        prior=json.loads(manifest.read_text())
        if prior.get('sha256')==pcap_hash: duplicates.append('existing benign/'+str(manifest))
    diversity=ROOT.parent/'benign'/'benign_diversity_bundle_v2.zip'
    if diversity.is_file():
        with zipfile.ZipFile(diversity) as z:
            for name in z.namelist():
                if name.endswith('/capture.json'):
                    prior=json.loads(z.read(name))
                    if prior.get('sha256')==pcap_hash: duplicates.append('existing diversity bundle/'+name)
    for manifest in (ROOT/'sessions').glob('*/import.json'):
        prior=json.loads(manifest.read_text())
        if prior['pcap_sha256']==pcap_hash: duplicates.append(str(manifest))
    if duplicates: raise SystemExit('Exact PCAP already inventoried: '+', '.join(duplicates)+'. Link evidence to the existing record; do not create another session.')
    sid=str(uuid.uuid4()); folder=ROOT/'sessions'/sid; folder.mkdir(mode=0o700,exist_ok=False)
    sources=[(a.pcap,'traffic.pcap'),(a.evidence,'evidence.original'),(a.capture_log,'capture.log')]
    hashes={}
    for src,name in sources:
        with src.open('rb') as r,(folder/name).open('xb') as w: shutil.copyfileobj(r,w)
        hashes[name]=sha(folder/name)
        if hashes[name]!=sha(src): raise RuntimeError('Source changed during copy: '+str(src))
    record={'id':sid,'environment':a.environment,'capture_point':a.capture_point,'scenario':a.scenario,
            'imported_at_utc':datetime.now(timezone.utc).isoformat(),'pcap_sha256':hashes['traffic.pcap'],
            'evidence_sha256':hashes['evidence.original'],'capture_log_sha256':hashes['capture.log'],
            'independent':None,'reviewer':None,'role':None,'windows':[],
            'status':'unreviewed; verify evidence, capture quality and independence',
            'warning':'Exact hash comparison does not detect partial overlap, replay, alternate capture views or similar sessions.'}
    sys.path.insert(0,str(PKG))
    from windows_v1 import packets,windows
    stats=Counter(); count=flows=0; error=None
    try:
        for _,rows in windows(packets(folder/'traffic.pcap'),stats): count+=1; flows+=len(rows)
    except Exception as exc: error=str(exc)
    record['extraction_probe']={'stats':dict(stats),'complete_windows':count,'flows':flows,'error':error}
    (folder/'import.json').write_text(json.dumps(record,indent=2)+'\n')
    with (folder/'SHA256SUMS').open('x') as f:
        for path in sorted(folder.iterdir()):
            if path.is_file() and path.name!='SHA256SUMS': f.write(f'{sha(path)}  {path.name}\n')
    print('Staged:',folder,'; status: unreviewed; extraction error:',error)
    if error: raise SystemExit(1)

if __name__=='__main__': main()
