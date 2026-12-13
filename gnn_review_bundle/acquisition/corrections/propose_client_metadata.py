#!/usr/bin/env python3
"""Produce non-authoritative metadata correction proposals from the v2 ZIP."""
import hashlib,io,json,zipfile
from pathlib import Path
from scapy.utils import PcapReader
from scapy.layers.inet import IP

root=Path(__file__).resolve().parents[2]
archive=root/'benign/benign_diversity_bundle_v2.zip'
output=Path(__file__).resolve().parent/'client_metadata_proposals.json'
if output.exists(): raise SystemExit('Refusing overwrite')
result=[]
with archive.open('rb') as f: bundle_hash=hashlib.file_digest(f,'sha256').hexdigest()
with zipfile.ZipFile(archive) as z:
 for path in sorted(n for n in z.namelist() if n.endswith('/environment.json')):
  env=json.loads(z.read(path)); parent=path.rsplit('/',1)[0]; names=env['names']['clients']
  proposed=[f'198.18.73.{i+10}' for i in range(len(names))]
  pcaps=[n for n in z.namelist() if n.startswith(parent+'/capture/') and n.endswith('/traffic.pcap')]
  events=[n for n in z.namelist() if n.startswith(parent+'/capture/') and n.endswith('/events.jsonl')]
  if len(pcaps)!=1 or len(events)!=1: raise ValueError(parent)
  ev=[json.loads(x) for x in z.read(events[0]).splitlines()]; src=sorted({x['source'] for x in ev})
  addresses=set()
  with PcapReader(io.BytesIO(z.read(pcaps[0]))) as reader:
   for packet in reader:
    if IP in packet: addresses.update((packet[IP].src,packet[IP].dst))
  observed=sorted(set(proposed)&addresses)
  result.append({'run_id':env['run_id'],'scenario':env['scenario'],'original_clients':env['clients'],
    'proposed_clients':proposed,'configured_client_count':len(names),'observed_client_addresses_in_pcap':observed,
    'activity_source_addresses':src,'unobserved_configured_addresses':sorted(set(proposed)-addresses),
    'pcap_sha256':hashlib.sha256(z.read(pcaps[0])).hexdigest(),'evidence':[path,pcaps[0],events[0]],
    'status':'PROPOSED; verify actual interface configuration; no original metadata changed',
    'basis':'collector configured host addresses as 198.18.73.(10 + client index); topology client names, PCAP and activity logs corroborate where observed'})
output.write_text(json.dumps({'bundle_sha256':bundle_hash,'proposals':result},indent=2)+'\n')
print('Wrote',len(result),'proposals:',output)
