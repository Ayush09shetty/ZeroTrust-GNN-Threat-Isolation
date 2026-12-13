#!/usr/bin/env python3
"""Collect ten independent, unreviewed isolated benign sessions; requires root."""
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from collections import Counter

BASE = Path(__file__).resolve().parent
BUNDLE = BASE.parent
PKG = BUNDLE.parent / 'zaso-vm-20261213-v1' / 'Custom' / 'gnn-retraining'
CAPTURE = PKG / 'capture.py'
PILOT = BUNDLE / 'pilot_review.py'
SCENARIOS = ['portal_and_dns','application_downloads','multiuser_portal','service_checks','dns_and_files',
             'variable_clients','background_mix','two_services','bursty_users','mixed_applications']
DURATION = 300
sys.path.insert(0, str(PKG))

def command(args):
    return subprocess.run(args, check=True, text=True, capture_output=True)

def hash_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024*1024), b''): h.update(block)
    return h.hexdigest()

def session(index, project):
    from mininet.net import Mininet
    from mininet.node import OVSSwitch
    from mininet.link import Link
    tag=secrets.token_hex(3); bridge='zb'+tag
    client_count = [2,3,5,2,4,6,3,5,6,4][index]
    names={'bridge':bridge,'server':'zs'+tag,'monitor':'zm'+tag,
           'clients':['z'+str(i)+tag for i in range(1,client_count+1)]}
    existing=command(['ovs-vsctl','list-br']).stdout.splitlines()
    for name in [bridge,names['server'],names['monitor'],*names['clients']]:
        if name in existing or subprocess.run(['ip','link','show',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:
            raise RuntimeError('Resource name collision: '+name)
    run_id=str(uuid.uuid4()); root=project/run_id; root.mkdir(mode=0o700)
    scenario=SCENARIOS[index]
    env='benign-isolated-'+run_id
    info={'run_id':run_id,'scenario':scenario,'environment_id':env,'bridge':bridge,
          'names':names,'independence':'separately started topology and workload; shared VM and software',
          'clock':'VM wall and monotonic; external UTC offset unknown','capture_seconds':DURATION}
    (root/'environment.json').write_text(json.dumps(info,indent=2)+'\n')
    net=Mininet(controller=None,switch=OVSSwitch,link=Link,build=False,autoSetMacs=False)
    processes=[]; errors=[]; stop=threading.Event(); event_lock=threading.Lock(); threads=[]
    try:
        sw=net.addSwitch(bridge,failMode='standalone')
        server=net.addHost(names['server'],ip='198.18.73.2/24')
        clients=[net.addHost(n,ip=f'198.18.73.{i+10}/24') for i,n in enumerate(names['clients'])]
        monitor=net.addHost(names['monitor'],ip=None)
        for host in [server,*clients,monitor]: net.addLink(host,sw)
        net.build(); net.start()
        mon_if=str(monitor.defaultIntf()); port=str(sw.connectionsTo(monitor)[0][0])
        command(['ovs-vsctl','--','--id=@p','get','Port',port,'--','--id=@m','create','Mirror','name=m'+tag,
                 'select-all=true','output-port=@p','--','set','Bridge',bridge,'mirrors=@m'])
        info.update(monitor_interface=mon_if,mirror_port=port,server='198.18.73.2',
                    clients=[host.IP() for host in clients], mirror=command(['ovs-vsctl','get','Bridge',bridge,'mirrors']).stdout.strip())
        (root/'environment.json').write_text(json.dumps(info,indent=2)+'\n')
        # Fresh, bounded service content; not copied from recordings.
        payload=root/'payload.bin'; payload.write_bytes(secrets.token_bytes(262144))
        for name,args in [('http2',['python3','-u','-m','http.server','8081','--bind','198.18.73.2','--directory',str(root)]),
            ('http',['python3','-u','-m','http.server','8080','--bind','198.18.73.2','--directory',str(root)]),
            ('dns',['dnsmasq','--keep-in-foreground','--conf-file=','--no-resolv','--no-hosts','--pid-file='+str(root/'dnsmasq.pid'),
                    '--bind-interfaces','--listen-address=198.18.73.2','--address=/lab.test/198.18.73.2','--log-queries','--log-facility=-'])]:
            log=(root/(name+'.log')).open('xb'); proc=server.popen(args,stdout=log,stderr=subprocess.STDOUT); processes.append((proc,log))
        time.sleep(1)
        if any(p.poll() is not None for p,_ in processes): raise RuntimeError('Service exited; inspect logs')
        # Fail closed unless a unique DNS query appears in the per-session log.
        query='probe-'+tag+'.lab.test'
        probe=clients[0].popen(['dig','+time=2','+tries=1','+short','@198.18.73.2',query,'A'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        probe_output=probe.communicate(timeout=6)[0]
        for _ in range(30):
            if query in (root/'dns.log').read_text(errors='replace'): break
            time.sleep(.1)
        else: raise RuntimeError('DNS query logging preflight failed; no capture started')
        if probe.returncode or '198.18.73.2' not in probe_output: raise RuntimeError('DNS query preflight failed')
        (root/'dns-preflight.json').write_text(json.dumps({'query':query,'source':'198.18.73.10','target':'198.18.73.2','time_ns':time.time_ns(),'output':probe_output,'logging_verified':True},indent=2)+'\n')
        log=(root/'capture-helper.log').open('xb')
        cap=monitor.popen([sys.executable,str(CAPTURE),'--interface',mon_if,'--environment',env,'--scenario',scenario,
                           '--seconds',str(DURATION),'--out',str(root/'capture')],stdout=log,stderr=subprocess.STDOUT)
        processes.append((cap,log))
        # Wait for tcpdump readiness, with a bounded timeout; never start workload before listening.
        ready=None
        for _ in range(100):
            found=list((root/'capture').glob('*/tcpdump.txt'))
            if found and 'listening on' in found[0].read_text(errors='replace'):
                ready=found[0].parent; break
            if cap.poll() is not None: raise RuntimeError('Capture exited before readiness')
            time.sleep(.1)
        if ready is None: raise RuntimeError('Capture did not report readiness')
        start_mono=time.monotonic(); deadline=start_mono+DURATION-6
        # Clock sampling is independent of workload events, including the quiet portions.
        def clock_sampler():
            with (root/'clock.jsonl').open('x') as f:
                while not stop.wait(1):
                    f.write(json.dumps({'wall_ns':time.time_ns(),'mono_ns':time.monotonic_ns()})+'\n'); f.flush()
        clock=threading.Thread(target=clock_sampler); clock.start(); threads.append(clock)
        plans=[['web','dns'],['file','app'],['web','app','dns'],['health','app','icmp'],['dns','file'],
               ['web','file','dns'],['dns','icmp','app'],['app','web','health'],['web','app','icmp'],['web','dns','icmp','file','app','health']]
        kinds=plans[index]
        eventfile=(ready/'events.jsonl').open('x',buffering=1)
        # Independent randomized schedules; no replay of old traffic.
        rng=random.Random(secrets.randbits(64)); schedule=[]
        for n in range(0,DURATION-12, {'background_mix':20,'bursty_users':3,'application_downloads':7}.get(scenario,11)):
            for kind in kinds:
                jitter=rng.uniform(0,2); client=rng.randrange(client_count)
                schedule.append((n+jitter,client,kind))
        schedule.sort()
        def execute(client,kind):
            ip=f'198.18.73.{client+10}'; target='198.18.73.2'
            cases={'app':(['curl','-fsS','--max-time','4','-o','/dev/null','http://198.18.73.2:8081/'],'TCP'),
                   'web':(['curl','-fsS','--max-time','4','-o','/dev/null','http://198.18.73.2:8080/'],'TCP'),
                   'file':(['curl','-fsS','--max-time','8','-o','/dev/null','http://198.18.73.2:8080/payload.bin'],'TCP'),
                   'health':(['curl','-fsSI','--max-time','4','-o','/dev/null','http://198.18.73.2:8080/'],'TCP'),
                   'dns':(['dig','+time=2','+tries=1','+short','@198.18.73.2','lab.test','A'],'UDP'),
                   'icmp':(['ping','-c','1','-W','2',target],'ICMP')}
            args,proto=cases[kind]; e={'start_ns':time.time_ns(),'mono_start_ns':time.monotonic_ns(),
                'source':ip,'target':target,'protocol':proto,'activity':kind,'command':args}
            try:
                p=clients[client].popen(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
                try: output=p.communicate(timeout=12)[0]; code=p.returncode
                except subprocess.TimeoutExpired: p.kill(); output=p.communicate()[0]; code=-1
                e.update(output=output[:1000],exit_code=code)
            except Exception as exc: e.update(output=str(exc),exit_code=-1)
            e.update(end_ns=time.time_ns(),mono_end_ns=time.monotonic_ns())
            with event_lock: eventfile.write(json.dumps(e)+'\n')
        for delay,client,kind in schedule:
            wait=start_mono+delay-time.monotonic()
            if wait>0: time.sleep(wait)
            if cap.poll() is not None or time.monotonic()>deadline: break
            t=threading.Thread(target=execute,args=(client,kind)); t.start(); threads.append(t)
        for t in threads[1:]: t.join()
        eventfile.close(); cap.wait(timeout=30); stop.set(); clock.join()
        if cap.returncode: errors.append('capture helper failed')
        # Original helper files, event evidence and pilot output stay together.
        for proc,log in processes[:3]:
            if proc.poll() is None: proc.terminate(); proc.wait(timeout=5)
            log.close()
        processes=processes[3:]
        from windows_v1 import packets, windows, digest
        meta=json.loads((ready/'capture.json').read_text()); events=[json.loads(x) for x in (ready/'events.jsonl').read_text().splitlines()]
        clocks=[json.loads(x) for x in (root/'clock.jsonl').read_text().splitlines()]
        offsets=[x['wall_ns']-x['mono_ns'] for x in clocks]
        stats=Counter(); win=flows=0
        try:
            for _,rows in windows(packets(ready/'traffic.pcap'),stats): win+=1; flows+=len(rows)
        except Exception as exc: errors.append('window extraction: '+str(exc))
        logtext=(ready/'tcpdump.txt').read_text(errors='replace'); match=re.search(r'(\d+) packets dropped by kernel',logtext)
        drops=int(match.group(1)) if match else None
        pilot=subprocess.run([sys.executable,str(PILOT),str(ready)],env={**os.environ,'PYTHONPATH':str(PKG)},text=True,capture_output=True)
        (root/'pilot.log').write_text(pilot.stdout+pilot.stderr)
        if pilot.returncode: errors.append('pilot_review failed')
        if drops is None or drops: errors.append('packet drops unknown or nonzero')
        if not offsets or max(offsets)-min(offsets)>100_000_000: errors.append('clock discontinuity or no clock samples')
        if any(e['exit_code'] != 0 for e in events): errors.append('activity failures')
        if not events or not win: errors.append('missing events or complete windows')
        if (meta['stopped_ns']-meta['requested_at_ns'])/1e9 < DURATION: errors.append('incomplete capture duration')
        if stats['supported'] == 0: errors.append('no supported packets')
        candidates=ready/'pilot_candidates.csv'
        if candidates.exists():
            with candidates.open(newline='') as f: candidate_rows=list(csv.DictReader(f))
            unsupported_windows=sum(not row['possible_event_lines'] for row in candidate_rows)
        else: unsupported_windows=None
        if digest(ready/'traffic.pcap')!=meta['sha256']: errors.append('PCAP hash mismatch')
        summary={'run_id':run_id,'capture_id':meta['id'],'scenario':scenario,'capture_seconds':(meta['stopped_ns']-meta['requested_at_ns'])/1e9,
                 'packets':stats['packets'],'supported_packets':stats['supported'],'flows':flows,'complete_windows':win,'drops':drops,
                 'events':len(events),'candidate_windows_without_event_overlap':unsupported_windows,'wall_minus_monotonic_spread_ms':(max(offsets)-min(offsets))/1e6 if offsets else None,
                 'external_utc_offset':'unknown','candidate_status':'unreviewed','errors':errors}
        (root/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
        # Manifest includes original capture, logs, events, metadata, pilot, and summaries.
        with (root/'SHA256SUMS').open('x') as manifest:
            for path in sorted(root.rglob('*')):
                if path.is_file() and path.name!='SHA256SUMS': manifest.write(hash_file(path)+'  '+path.relative_to(root).as_posix()+'\n')
        return summary
    finally:
        stop.set()
        for proc,log in reversed(processes):
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
            if not log.closed: log.close()
        net.stop()
        manifest_path=root/'SHA256SUMS'
        if not manifest_path.exists():
            with manifest_path.open('x') as manifest:
                for path in sorted(root.rglob('*')):
                    if path.is_file() and path.name!='SHA256SUMS':
                        manifest.write(hash_file(path)+'  '+path.relative_to(root).as_posix()+'\n')

def main():
    if os.geteuid()!=0: raise SystemExit('Run with sudo in the local terminal; no password is accepted by this script.')
    project=BASE/('diversity-'+str(uuid.uuid4())); project.mkdir(mode=0o700)
    results=[]
    for i,scenario in enumerate(SCENARIOS):
        print(f'{i+1}/10 {scenario}',flush=True)
        try: results.append(session(i,project))
        except Exception as exc:
            results.append({'scenario':scenario,'errors':[str(exc)]})
            print('Session failed:',exc,flush=True)
        (project/'summary.json').write_text(json.dumps(results,indent=2)+'\n')
    print('Collection output:',project,flush=True)
    if len(results)!=10 or any(row.get('errors') or not row.get('capture_id') for row in results):
        print('Collection incomplete or flagged; no bundle created. Preserve results for review.',flush=True)
        return
    archive=BASE/'benign_diversity_bundle_v2.zip'
    if archive.exists():
        raise SystemExit(f'Refusing to overwrite existing bundle: {archive}')
    paths=[(p,'collection/'+p.relative_to(project).as_posix()) for p in sorted(project.rglob('*')) if p.is_file()]
    paths += [(Path(__file__),'scripts/collect_diversity.py'),(CAPTURE,'scripts/capture.py'),
              (PKG/'windows_v1.py','scripts/windows_v1.py'),(PILOT,'scripts/pilot_review.py')]
    entries=[]
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for path,name in paths:
            digest=hashlib.sha256()
            with path.open('rb') as src,z.open(name,'w') as dest:
                for block in iter(lambda:src.read(1024*1024),b''):
                    digest.update(block); dest.write(block)
            entries.append((name,digest.hexdigest()))
        z.writestr('SHA256SUMS',''.join(f'{h}  {name}\n' for name,h in entries))
    with zipfile.ZipFile(archive) as z:
        if z.testzip() is not None: raise RuntimeError('ZIP integrity check failed')
        for name,expected in entries:
            digest=hashlib.sha256()
            with z.open(name) as src:
                for block in iter(lambda:src.read(1024*1024),b''): digest.update(block)
            if digest.hexdigest()!=expected: raise RuntimeError('ZIP hash mismatch: '+name)
    print('Verified bundle:',archive,flush=True)
    print('Bundle SHA-256:',hash_file(archive),flush=True)

if __name__=='__main__': main()
