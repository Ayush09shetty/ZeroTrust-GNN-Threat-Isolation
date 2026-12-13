#!/usr/bin/env python3
"""Generate auditable review aids; no automatic human approval or labels."""
import argparse,csv,hashlib,json,math,statistics,sys,zipfile
from collections import Counter,defaultdict
from pathlib import Path

BUNDLE=Path(__file__).resolve().parents[2]
PKG=BUNDLE.parent/'zaso-vm-20261213-v1/Custom/gnn-retraining'
sys.path.insert(0,str(PKG))
from windows_v1 import packets,windows,EDGE,digest
from scapy.layers.inet import IP,TCP,UDP,ICMP
from scapy.layers.l2 import ARP

p=argparse.ArgumentParser();p.add_argument('input',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
source=a.input.resolve(); out=a.output.resolve(); out.mkdir(parents=True,exist_ok=False)
rows=[]; features=defaultdict(list); protocols=Counter(); all_sessions=[]; session_reports=[]
for session in sorted(x for x in source.iterdir() if x.is_dir() and (x/'environment.json').is_file()):
    env=json.loads((session/'environment.json').read_text()); summary=json.loads((session/'summary.json').read_text())
    capture_dirs=list((session/'capture').glob('*/capture.json'))
    if len(capture_dirs)!=1: raise ValueError(f'{session}: expected one capture')
    cap=capture_dirs[0].parent; meta=json.loads((cap/'capture.json').read_text()); pcap=cap/'traffic.pcap'
    events=[json.loads(l) for l in (cap/'events.jsonl').read_text().splitlines()]
    expected={env['server'],*env['clients']}; failures=[]
    for line in (session/'SHA256SUMS').read_text().splitlines():
        sha,name=line.split('  ',1)
        if digest(session/name)!=sha: failures.append(name)
    logs={name:(session/name).read_text(errors='replace') for name in ('http.log','dns.log')}
    capturelog=(cap/'tcpdump.txt').read_text(errors='replace')
    packet_by_window=defaultdict(list)
    for n,pkt in enumerate(packets(pcap),1):
        ts=float(pkt.time); record={'number':n,'timestamp':ts,'length':len(pkt)}
        if IP in pkt:
            ip=pkt[IP]; record.update(source=ip.src,target=ip.dst,ip_protocol=int(ip.proto))
            if TCP in pkt: record.update(protocol='TCP',sport=int(pkt[TCP].sport),dport=int(pkt[TCP].dport),flags=str(pkt[TCP].flags))
            elif UDP in pkt: record.update(protocol='UDP',sport=int(pkt[UDP].sport),dport=int(pkt[UDP].dport))
            elif ICMP in pkt: record.update(protocol='ICMP',icmp_type=int(pkt[ICMP].type))
            else: record['protocol']='OTHER_IP'
            record['unexpected_endpoints']=not ({ip.src,ip.dst}<=expected)
        elif ARP in pkt: record.update(protocol='ARP',source=pkt[ARP].psrc,target=pkt[ARP].pdst)
        else: record.update(protocol='OTHER_LINK')
        packet_by_window[int(ts)//5*5].append(record)
    cnt=Counter(); session_rows=[]
    for start,flows in windows(packets(pcap),cnt):
        pkts=packet_by_window[start]; ip_pkts=[x for x in pkts if 'ip_protocol' in x]
        for x in ip_pkts: protocols[x['protocol']]+=1
        unexpected=[x['number'] for x in ip_pkts if x.get('unexpected_endpoints') or x['protocol']=='OTHER_IP']
        related=[(i,e) for i,e in enumerate(events,1) if e['start_ns']<(start+5)*10**9 and e['end_ns']>start*10**9]
        failed=[i for i,e in related if e['exit_code']!=0]
        unexplained=[]
        for pkt in ip_pkts:
            # Coarse candidate match; connections may straddle event timing/window edges.
            if not any({pkt['source'],pkt['target']}=={e['source'],e['target']} and pkt['protocol']==e['protocol']
                       and e['start_ns']<=pkt['timestamp']*1e9<=e['end_ns'] for _,e in related): unexplained.append(pkt['number'])
        bad_capture=bool(failures or summary.get('errors') or summary.get('drops')!=0 or meta.get('sha256')!=digest(pcap))
        reason=[]
        if bad_capture: reason.append('capture integrity or quality failure')
        if unexpected: reason.append('unexpected endpoint or IP protocol')
        if failed: reason.append('overlapping failed activity')
        if unexplained: reason.append('packets lack exact event interval/protocol match')
        if not related: reason.append('no overlapping activity event')
        reason.append('human review of packet contents and service logs required; UTC offset unknown')
        status='EXCLUDED' if bad_capture else 'NEEDS_MANUAL_REVIEW'
        row={'session_id':meta['id'],'run_id':env['run_id'],'scenario':env['scenario'],'start':start,'end':start+5,
             'outcome':status,'reason':'; '.join(reason),'packet_count':len(pkts),'ip_packets':len(ip_pkts),
             'flows':len(flows),'protocols':json.dumps(dict(Counter(x['protocol'] for x in pkts)),sort_keys=True),
             'event_lines':' '.join(str(i) for i,_ in related),'unexplained_packets':' '.join(map(str,unexplained)),
             'unexpected_packets':' '.join(map(str,unexpected)), 'service_logs':'http.log; dns.log',
             'pcap_sha256':meta['sha256']}
        rows.append(row);session_rows.append(row)
        with (out/'packet_inventory.jsonl').open('a') as f:
            f.write(json.dumps({'session_id':meta['id'],'start':start,'packets':pkts})+'\n')
        for flow in flows:
            for field in EDGE: features[field].append(float(flow[field]))
    session_reports.append({'run_id':env['run_id'],'session_id':meta['id'],'scenario':env['scenario'],'windows':len(session_rows),
        'packets_in_windows':sum(r['packet_count'] for r in session_rows),'flows':sum(r['flows'] for r in session_rows),
        'event_count':len(events),'source_hosts':env['clients'],'destination_hosts':[env['server']],
        'drops':summary.get('drops'),'clock_spread_ms':summary.get('wall_minus_monotonic_spread_ms'),
        'manifest_failures':failures,'http_log_bytes':len(logs['http.log']),'dns_log_bytes':len(logs['dns.log']),
        'capture_log':capturelog})
    all_sessions.append({'id':meta['id'],'environment':env['environment_id'],'capture_point':meta['capture_point'],
        'scenario':meta['scenario'],'pcap':str(pcap.relative_to(source)),'sha256':meta['sha256'],
        'evidence':str((cap/'events.jsonl').relative_to(source)),'evidence_sha256':digest(cap/'events.jsonl'),
        'reviewer':None,'role':None,'independent':None,'windows':[],
        'review_status':'proposal only; no approved windows'})

def write_csv(path,data,fields):
    with path.open('x',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(data)
fields=list(rows[0]) if rows else ['session_id','outcome','reason']
write_csv(out/'window_review.csv',rows,fields)
write_csv(out/'excluded_windows.csv',[r for r in rows if r['outcome']=='EXCLUDED'],fields)
summary=[]
for name,vals in features.items():
    v=sorted(vals); summary.append({'feature':name,'count':len(v),'min':v[0],'median':statistics.median(v),'max':v[-1],
                                    'distinct':len(set(v)),'constant':len(set(v))==1,'zero_count':sum(x==0 for x in v)})
write_csv(out/'benign_feature_summary.csv',summary,['feature','count','min','median','max','distinct','constant','zero_count'])
(out/'reviewed_sessions_proposed.json').write_text(json.dumps(all_sessions,indent=2)+'\n')
(out/'session_evidence_summary.json').write_text(json.dumps(session_reports,indent=2)+'\n')
status=Counter(r['outcome'] for r in rows)
(out/'benign_review_report.md').write_text('# Benign review assistance (not approved)\n\n'+
 f'Windows: {len(rows)}. Outcomes: {dict(status)}. Flows: {sum(r["flows"] for r in rows)}. '+
 f'IP packet protocols: {dict(protocols)}.\n\n'+
 'These are automated review aids, not a full human inspection of payloads, activity authenticity, or service logs. No window is VERIFIED_BENIGN. '+
 'See packet_inventory.jsonl and original PCAPs for packet records and exact contents; window_review.csv identifies event references and unexplained packets. '+
 'The proposed manifest intentionally lacks reviewer, role and approved windows; it is not ready for review.py. UTC offset is unknown. '+
 'Sessions share one VM, subnet, server, generated payload pattern and automated traffic; split by independent sessions, reserve independent environments if possible, and do not use correlated windows in multiple partitions. '+
 'Timing, topology and repeated service patterns can cause leakage. Review service logs and all background traffic before any manual decisions.\n')
print('Windows:',len(rows),'outcomes:',dict(status),'output:',out)
