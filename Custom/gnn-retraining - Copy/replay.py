"""Compare CSV graph input with a second, streaming replay. No class labels."""
import csv
import io
import json
from itertools import zip_longest
from pathlib import Path
import torch
from pipeline import live_graphs
from windows_v1 import FIELDS, digest, graph, packets, windows

HERE = Path(__file__).resolve().parent


def compare(path):
    offline = windows(packets(path))
    live = live_graphs(packets(path))
    for (start, rows), g in zip_longest(offline, live):
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(dict(experiment_id=path.name, **r) for r in rows)
        buffer.seek(0)
        expected = graph(list(csv.DictReader(buffer)))
        if start != g.window_id or not all(torch.equal(expected[k], g[k])
                                           for k in ('x', 'edge_index', 'edge_attr')):
            raise ValueError(f'Graph mismatch {path} {start}')
        yield start, len(rows), g.num_nodes


if __name__ == '__main__':
    count = flows = files = 0
    with (HERE/'data/inventory.csv').open() as inv, (HERE/'data/candidates.csv').open('w', newline='') as out:
        writer = csv.writer(out)
        writer.writerow(['pcap','start','flows','nodes'])
        for item in csv.DictReader(inv):
            path = HERE.parent/'zaso-dataset/captures'/item['pcap']
            if digest(path) != item['sha256']:
                raise ValueError(f'Capture changed: {path}')
            windows_seen = list(compare(path))
            if len(windows_seen) != int(item['complete_windows']):
                raise ValueError(f'Inventory mismatch: {path}')
            files += 1
            for start, n, nodes in windows_seen:
                writer.writerow([item['pcap'],start,n,nodes])
                count += 1
                flows += n
    print(json.dumps(dict(files=files, matched_windows=count, flows=flows)))
