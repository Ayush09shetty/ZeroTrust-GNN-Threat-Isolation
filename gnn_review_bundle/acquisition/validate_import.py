#!/usr/bin/env python3
"""Read-only evidence checks. A pass never establishes ground truth or independence."""
import argparse,hashlib,json,re,sys
from collections import Counter
from pathlib import Path

ROOT=Path(__file__).resolve().parent
PKG=ROOT.parent.parent/'zaso-vm-20261213-v1/Custom/gnn-retraining'
sys.path.insert(0,str(PKG))
from windows_v1 import packets,windows,digest
from scapy.layers.inet import IP

p=argparse.ArgumentParser();p.add_argument('session',type=Path);p.add_argument('--events',type=Path,required=True,help='timestamped activity JSONL')
p.add_argument('--service-log',type=Path,action='append',required=True);a=p.parse_args()
s=a.session.resolve();meta=json.loads((s/'import.json').read_text()); errors=[]; warnings=[]
for filename,key in [('traffic.pcap','pcap_sha256'),('evidence.original','evidence_sha256'),('capture.log','capture_log_sha256')]:
 if digest(s/filename)!=meta[key]: errors.append('hash mismatch: '+filename)
logs=[]
for path in a.service_log:
 if not path.is_file() or not path.stat().st_size: warnings.append('missing or empty service evidence: '+str(path))
 else: logs.append({'path':str(path.resolve()),'sha256':digest(path),'bytes':path.stat().st_size})
try: events=[json.loads(line) for line in a.events.read_text().splitlines() if line.strip()]
except Exception as exc: events=[];errors.append('events unreadable: '+str(exc))
if not events: warnings.append('no timestamped activity intervals')
packet_times=[]; endpoint_pairs=set(); prev=None; regressions=0
for pkt in packets(s/'traffic.pcap'):
 t=float(pkt.time); packet_times.append(t)
 if prev is not None and t<prev: regressions+=1
 prev=t
 if IP in pkt: endpoint_pairs.add((pkt[IP].src,pkt[IP].dst))
if regressions: warnings.append(f'{regressions} capture-order timestamp regressions; shared extractor reordering must be assessed')
if not packet_times: errors.append('empty PCAP')
for i,e in enumerate(events,1):
 try:
  start=int(e['start_ns'])/1e9;end=int(e['end_ns'])/1e9
  if start>=end: raise ValueError('start must precede end')
  if packet_times and (end<min(packet_times) or start>max(packet_times)): warnings.append(f'event {i} outside PCAP bounds')
  if (e['source'],e['target']) not in endpoint_pairs and (e['target'],e['source']) not in endpoint_pairs: warnings.append(f'event {i} endpoint pair not observed')
  if e.get('protocol') not in ('TCP','UDP','ICMP'): warnings.append(f'event {i} missing or unsupported protocol')
 except (KeyError,ValueError,TypeError) as exc: errors.append(f'event {i} invalid: {exc}')
text=(s/'capture.log').read_text(errors='replace');m=re.search(r'(\d+) packets dropped by kernel',text)
drops=int(m.group(1)) if m else None
if drops is None: warnings.append('kernel drop count unknown')
elif drops: warnings.append(f'{drops} packets dropped by kernel')
stats=Counter();count=flows=0
try:
 for _,rows in windows(packets(s/'traffic.pcap'),stats): count+=1;flows+=len(rows)
except Exception as exc: errors.append('shared extractor: '+str(exc))
if not count: warnings.append('no complete supported windows')
print(json.dumps({'session':str(s),'pcap_sha256':meta['pcap_sha256'],'activity_sha256':digest(a.events),
 'service_evidence':logs,'packet_bounds_epoch':[min(packet_times),max(packet_times)] if packet_times else None,
 'capture_order_regressions':regressions,'packet_count':len(packet_times),'window_count':count,'flow_count':flows,
 'extractor_stats':dict(stats),'kernel_drops':drops,'activity_intervals':len(events),'errors':errors,'warnings':warnings,
 'status':'UNREVIEWED','manual_requirements':['verify activity authorization and intent, full packet content and service-log correspondence',
 'verify independent session and environment, overlapping captures and replay beyond hash matches',
 'verify time source, uncertainty, capture coverage, truncation, drops beyond kernel counters and background traffic',
 'review and explicitly approve or exclude each window; no label inferred by this script']},indent=2))
if errors: raise SystemExit(1)
