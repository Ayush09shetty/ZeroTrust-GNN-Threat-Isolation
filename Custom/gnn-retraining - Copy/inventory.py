"""Unlabeled triage only. No session identity inferred from filenames."""
import csv
import sys
from collections import Counter
from pathlib import Path
from windows_v1 import digest, packets, windows

if __name__ == '__main__':
    root = Path(sys.argv[1])
    with Path(sys.argv[2]).open('w', newline='') as out:
        writer = csv.writer(out)
        writer.writerow(['pcap','sha256','first','last','packets','supported','complete_windows','flows','status'])
        for file in sorted(root.rglob('*.pcap')):
            stats = Counter()
            count = flows = 0
            status = 'unreviewed'
            try:
                for start, rows in windows(packets(file), stats):
                    count += 1
                    flows += len(rows)
            except Exception as exc:
                status = 'rejected (partial counts): ' + str(exc)
            writer.writerow([file.relative_to(root).as_posix(),digest(file),stats.get('first'),stats.get('last'),
                             stats['packets'],stats['supported'],count,flows,status])
            out.flush()
