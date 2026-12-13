#!/usr/bin/env python3
"""Audit a normalized flow CSV without changing or relabeling it."""
import argparse
import collections
import csv
import json
import math
from pathlib import Path

CLASSES = ('BENIGN', 'RECONNAISSANCE', 'BRUTE_FORCE', 'DOS', 'WEB_ATTACK', 'LATERAL_MOVEMENT')
FEATURES = ('source_port', 'destination_port', 'flow_duration', 'total_packets', 'total_bytes', 'forward_packets', 'backward_packets', 'forward_bytes', 'backward_bytes', 'packets_per_sec', 'bytes_per_sec', 'tcp_syn', 'tcp_ack', 'tcp_fin', 'icmp_requests', 'icmp_replies', 'http_requests', 'http_get_requests', 'http_unique_methods', 'avg_uri_length', 'max_uri_length', 'ssh_connections', 'unique_source_ports')
REQUIRED = ('experiment_id', 'timestamp', 'source_ip', 'destination_ip', 'attack_type', 'protocol') + FEATURES

def audit(path):
    counts, experiments, labels, missing, nonzero = (collections.Counter() for _ in range(5))
    groups = collections.defaultdict(set)
    with path.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        absent = sorted(set(REQUIRED) - set(reader.fieldnames or []))
        if absent:
            raise ValueError(f'Missing columns: {absent}')
        for row in reader:
            label = row['attack_type'].strip().upper().replace('-', '_')
            exp = row['experiment_id'].strip()
            counts[label] += 1
            groups[exp].add(label)
            experiments[(label, exp)] += 1
            for col in REQUIRED:
                if not (row[col] or '').strip(): missing[col] += 1
            for col in ('timestamp',) + FEATURES:
                try:
                    value = float(row[col])
                    if not math.isfinite(value): raise ValueError()
                    if col in FEATURES and value != 0: nonzero[(label, col)] += 1
                except (TypeError, ValueError): missing[f'invalid:{col}'] += 1
    by_class = {c: sum(1 for label, exp in experiments if label == c and exp) for c in CLASSES}
    return {'rows': sum(counts.values()), 'rows_per_class': dict(counts), 'experiments_per_class': by_class,
            'rows_per_experiment': {f'{label}/{exp}': n for (label, exp), n in sorted(experiments.items())},
            'mixed_label_experiments': {k: sorted(v) for k, v in groups.items() if len(v) > 1},
            'missing_or_invalid': dict(missing), 'unknown_classes': sorted(set(counts) - set(CLASSES)),
            'nonzero_feature_rows_by_class': {c: {feature: nonzero[(c, feature)] for feature in FEATURES} for c in CLASSES},
            'notes': ['Zero counts can mean absent instrumentation, not absence of traffic. Verify against captures.', 'Experiment IDs alone do not prove capture sessions or network environments are independent.']}

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dataset', type=Path)
    parser.add_argument('--output', type=Path, default=Path(__file__).parent / 'data' / 'audit.json')
    args = parser.parse_args()
    reviewed = args.dataset.name == 'reviewed_master.csv'
    if reviewed:
        from review import check
        try:
            report = check(args.dataset)[0]
        except (OSError, ValueError, KeyError, TypeError) as error:
            report = {'valid': False, 'error': str(error)}
        if args.output.name == 'audit.json':
            args.output = args.dataset.parent / 'reviewed_audit.json'
    else:
        report = audit(args.dataset)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report if reviewed else {k: report[k] for k in ('rows', 'rows_per_class', 'experiments_per_class', 'mixed_label_experiments', 'missing_or_invalid', 'unknown_classes')}, indent=2))
    print(f'Audit saved to {args.output}')
    if reviewed and not report['valid']:
        raise SystemExit(1)
