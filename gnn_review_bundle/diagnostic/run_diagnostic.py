#!/usr/bin/env python3
"""One isolated benign diagnostic; run as root, never used as reviewed data."""
import datetime
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
PROJECT = ROOT.parent
CAPTURE = PROJECT / 'zaso-vm-20261213-v1/Custom/gnn-retraining/capture.py'

def run(args, **kwargs):
    return subprocess.run(args, text=True, check=True, **kwargs)

def main():
    if os.geteuid() != 0:
        raise SystemExit('Run with sudo as documented; no password is accepted by this script.')
    from mininet.net import Mininet
    from mininet.node import OVSSwitch
    from mininet.link import Link
    tag = secrets.token_hex(3)
    names = {'bridge': 'zd' + tag, 'client': 'zc' + tag, 'server': 'zs' + tag, 'monitor': 'zm' + tag}
    bridge = names['bridge']
    # Never reuse any bridge or interface name.
    for name in names.values():
        if subprocess.run(['ip','link','show',name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            raise SystemExit(f'Name collision: {name}; nothing created')
    # An OVS database failure must not be treated as an absent bridge.
    existing = run(['ovs-vsctl','list-br'], capture_output=True).stdout.splitlines()
    if bridge in existing:
        raise SystemExit('Bridge collision; nothing created')
    sid = str(uuid.uuid4())
    out = ROOT / 'diagnostic' / 'runs' / sid
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    info = {'diagnostic_id':sid, 'environment_id':'isolated-mininet-' + sid,
            'names':names, 'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'purpose':'diagnostic only; not a reviewed session'}
    (out/'run.json').write_text(json.dumps(info, indent=2)+'\n')
    net = Mininet(controller=None, switch=OVSSwitch, link=Link, build=False, autoSetMacs=False)
    processes = []
    try:
        sw = net.addSwitch(bridge, failMode='standalone')
        client = net.addHost(names['client'], ip='198.18.73.1/24')
        server = net.addHost(names['server'], ip='198.18.73.2/24')
        monitor = net.addHost(names['monitor'], ip=None)
        net.addLink(client, sw)
        net.addLink(server, sw)
        net.addLink(monitor, sw)
        net.build(); net.start()
        mon_if = str(monitor.defaultIntf())
        port = str(sw.connectionsTo(monitor)[0][0])
        # Only set a mirror on the newly created bridge.
        run(['ovs-vsctl','--','--id=@p','get','Port',port,'--','--id=@m','create','Mirror',
             'name=diag-'+tag,'select-all=true','output-port=@p','--','set','Bridge',bridge,'mirrors=@m'], capture_output=True)
        (out/'topology.txt').write_text('bridge='+bridge+'\nmonitor_interface='+mon_if+'\nmirror_port='+port+'\n'+
            run(['ovs-vsctl','get','Bridge',bridge,'mirrors'],capture_output=True).stdout)
        # Dedicated subprocesses, files opened exclusively, no account changes.
        for name, args in [('http',['python3','-m','http.server','8080','--bind','198.18.73.2','--directory',str(out)]),
                           ('dns',['dnsmasq','--keep-in-foreground','--conf-file=','--no-resolv','--no-hosts',
                                   '--pid-file='+str(out/'dnsmasq.pid'),'--bind-interfaces','--listen-address=198.18.73.2',
                                   '--address=/diag.test/198.18.73.2','--log-queries'])]:
            log=(out/(name+'.log')).open('xb')
            proc=server.popen(args, stdout=log, stderr=subprocess.STDOUT)
            processes.append((proc,log))
        time.sleep(1)
        for name, (proc, _) in zip(('HTTP', 'DNS'), processes):
            if proc.poll() is not None:
                raise RuntimeError(f'{name} diagnostic service exited with status {proc.returncode}; inspect {out / (name.lower() + chr(46) + "log")}')
        capture_log=(out/'capture-helper.log').open('xb')
        cap=monitor.popen([sys.executable,str(CAPTURE),'--interface',mon_if,'--environment',info['environment_id'],
                            '--scenario','benign diagnostic; excluded from dataset','--seconds','18',
                            '--out',str(out/'capture')],stdout=capture_log,stderr=subprocess.STDOUT)
        processes.append((cap,capture_log))
        time.sleep(3)
        if cap.poll() is not None: raise RuntimeError('Capture failed to start; inspect capture-helper.log')
        activity=[]
        for args in [['ping','-c','2','-W','2','198.18.73.2'],
                     ['curl','--max-time','5','-sS','-o','/dev/null','-w','HTTP %{http_code}\\n','http://198.18.73.2:8080/'],
                     ['dig','+time=2','+tries=1','@198.18.73.2','diag.test','A']]:
            start=datetime.datetime.now(datetime.timezone.utc).isoformat()
            result=client.popen(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            output=result.communicate(timeout=12)[0]
            activity.append({'start_utc':start,'end_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
                             'command':args,'exit_code':result.returncode,'output':output})
        (out/'activity.json').write_text(json.dumps(activity,indent=2)+'\n')
        cap.wait(timeout=30)
        if cap.returncode: raise RuntimeError('Capture helper failed; inspect log')
        if any(a['exit_code'] for a in activity): raise RuntimeError('Diagnostic activity failed; inspect activity.json')
        print('Diagnostic output:',out)
    finally:
        for proc,log in reversed(processes):
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
            log.close()
        net.stop()
        print('Stopped diagnostic-owned Mininet resources only; output:',out)

if __name__ == '__main__': main()
