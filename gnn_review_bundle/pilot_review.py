"""Run beside windows_v1.py or set PYTHONPATH to the verified workspace."""
import argparse
import csv
import json
from pathlib import Path
from windows_v1 import digest, packets, windows


def review(folder):
    meta = json.loads((folder/'capture.json').read_text())
    path = folder/'traffic.pcap'
    if meta.get('returncode') != 0 or digest(path) != meta['sha256']:
        raise ValueError('Failed capture or PCAP hash mismatch')
    events = [json.loads(line) for line in (folder/'events.jsonl').read_text().splitlines()]
    if not events:
        raise ValueError('No activity evidence')
    probes = []
    for e in events:
        if not (meta['requested_at_ns'] <= e['start_ns'] < e['end_ns'] <= meta['stopped_ns']
                and e['mono_start_ns'] < e['mono_end_ns']):
            raise ValueError('Invalid event bounds or clock discontinuity')
        probes.extend([(e['mono_start_ns'], e['start_ns']), (e['mono_end_ns'], e['end_ns'])])
    offsets = [wall-mono for mono,wall in probes]
    print('Observed wall-minus-monotonic spread (ms):', (max(offsets)-min(offsets))/1e6)
    rows = []
    for start, flows in windows(packets(path)):
        refs = []
        for i,e in enumerate(events,1):
            if (e['start_ns'] < (start+5)*10**9 and e['end_ns'] > start*10**9
                    and e['exit_code'] == 0 and any(
                        {f['source_ip'],f['destination_ip']} == {e['source'],e['target']}
                        and f['protocol'] == e['protocol'] for f in flows)):
                refs.append(str(i))
        rows.append([meta['id'],start,len(flows),' '.join(refs),'unreviewed'])
    with (folder/'pilot_candidates.csv').open('x',newline='') as out:
        writer = csv.writer(out)
        writer.writerow(['session','start','flows','possible_event_lines','status'])
        writer.writerows(rows)
    print(len(rows),'windows. References are coarse overlaps only. Check packet times, service logs and tcpdump.txt.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('folder',type=Path)
    review(parser.parse_args().folder)

