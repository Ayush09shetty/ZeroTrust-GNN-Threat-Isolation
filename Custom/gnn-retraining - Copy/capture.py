"""Run inside an authorized Mininet monitor namespace, once per independent run."""
import argparse
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import time
import uuid


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--interface', required=True)
    p.add_argument('--environment', required=True)
    p.add_argument('--scenario', required=True)
    p.add_argument('--seconds', type=int, required=True)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    if args.seconds <= 10:
        p.error('Allow time for complete windows')
    sid = str(uuid.uuid4())
    directory = args.out.resolve()/sid
    directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    capture = directory/'traffic.pcap'
    meta = dict(id=sid, capture_point=args.interface, environment=args.environment,
                scenario=args.scenario, requested_seconds=args.seconds,
                pcap=str(capture), requested_at_ns=time.time_ns(), windows=[])
    record = directory/'capture.json'
    record.write_text(json.dumps(meta, indent=2))
    with (directory/'tcpdump.txt').open('xb') as log, capture.open('xb') as output:
        process = subprocess.Popen(['tcpdump','-i',args.interface,'-n','-s','0','-U','-w','-'],
                                   stdout=output, stderr=log)
        try:
            process.wait(timeout=args.seconds)
        except subprocess.TimeoutExpired:
            pass
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            process.wait()
    stopped = time.time_ns()
    h = hashlib.sha256()
    with capture.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1048576), b''):
            h.update(chunk)
    meta.update(stopped_ns=stopped, sha256=h.hexdigest(), returncode=process.returncode)
    record.write_text(json.dumps(meta, indent=2))
    print(record)
    if process.returncode or capture.stat().st_size <= 24 or stopped-meta['requested_at_ns'] < args.seconds*10**9:
        raise SystemExit('Capture failed or empty. Inspect tcpdump.txt.')


if __name__ == '__main__':
    main()
