#!/usr/bin/env python3
"""Read-only validation of an isolated diagnostic run; never assigns labels."""
import argparse
from collections import Counter
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent/'zaso-vm-20261213-v1/Custom/gnn-retraining'))
from windows_v1 import digest, packets, windows
from scapy.layers.inet import IP, TCP, UDP, ICMP

p=argparse.ArgumentParser()
p.add_argument('run', type=Path)
a=p.parse_args()
run=a.run.resolve()
files=list((run/'capture').glob('*/traffic.pcap'))
if len(files)!=1: raise SystemExit('Expected one diagnostic PCAP')
pcap=files[0]
meta=json.loads((pcap.parent/'capture.json').read_text())
items=list(packets(pcap))
counts=Counter(); signatures=Counter(); times=[]
for pkt in items:
    times.append(float(pkt.time))
    if IP not in pkt: continue
    ip=pkt[IP]; counts[f'{ip.src}->{ip.dst}']+=1
    if ICMP in pkt and ip[ICMP].type in (0,8):
        ic=ip[ICMP]; counts['icmp_request' if ic.type==8 else 'icmp_reply']+=1
        signatures[(ic.type,ic.id,ic.seq,ip.src,ip.dst)]+=1
    if TCP in pkt: counts['tcp_packets']+=1
    if UDP in pkt: counts['udp_packets']+=1
stats=Counter(); error=None
try: window_count=sum(1 for _ in windows(iter(items),stats))
except Exception as exc: window_count=0; error=str(exc)
log=(pcap.parent/'tcpdump.txt').read_text(errors='replace')
activity=json.loads((run/'activity.json').read_text())
print(json.dumps({'pcap':str(pcap),'sha256':digest(pcap),'hash_matches_capture_json':digest(pcap)==meta['sha256'],
                  'packets':len(items),'packet_bounds_epoch_utc':[min(times),max(times)] if times else None,
                  'timestamp_regressions':sum(b<a for a,b in zip(times,times[1:])),
                  'counts':dict(counts),'duplicate_icmp_identifiers':{str(k):v for k,v in signatures.items() if v>1},
                  'shared_windows':window_count,'shared_extractor_stats':dict(stats),'shared_extractor_error':error,
                  'activity_exit_codes':[x['exit_code'] for x in activity],'tcpdump_log':log,
                  'interpretation':'Review request/reply counts, duplicate indicators and actual drop counts; timestamps are not independently UTC verified.'},indent=2))
