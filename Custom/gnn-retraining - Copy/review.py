"""Reproducible, fail-closed dataset construction from human decisions."""
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from windows_v1 import CLASSES, EDGE, FIELDS, SECONDS, digest, packets, windows

DATA = Path(__file__).resolve().parent / 'data'
CSV = DATA / 'reviewed_master.csv'
ROLES = ('train', 'validation_a', 'validation_b', 'test')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decisions(folder):
    manifest = folder / 'sessions.json'
    sessions = json.loads(manifest.read_text(encoding='utf-8-sig'))
    require(isinstance(sessions, list), 'Expected session list')
    seen, rows, labels = set(), [], {}
    ranges = defaultdict(list)
    for s in sessions:
        for key in ('id','environment','capture_point','scenario','reviewer','pcap','sha256',
                    'evidence','evidence_sha256','role'):
            require(isinstance(s.get(key), str) and s[key].strip() == s[key] and s[key], key)
        sid = s['id']
        require(s['role'] in ROLES and s.get('independent') is True, sid)
        require(sid not in seen and s['sha256'] not in seen, 'Duplicate session or PCAP')
        seen.update([sid, s['sha256']])
        path = folder / s['pcap']
        evidence = folder / s['evidence']
        require(digest(path) == s['sha256'] and evidence.stat().st_size > 0
                and digest(evidence) == s['evidence_sha256'] != s['sha256'], 'Provenance mismatch')
        approved = {}
        for w in s['windows']:
            start, label = w['start'], w['label']
            require(type(start) is int and start % SECONDS == 0 and start not in approved,
                    'Duplicate or unaligned window')
            require(label in CLASSES and w.get('verified') is True and
                    type(w.get('mixed')) is bool and isinstance(w.get('reference'), str)
                    and w['reference'].strip(), 'Unverified window')
            require(start <= w['event_start'] < w['event_end'] <= start + SECONDS,
                    'Expected clipped event interval')
            approved[start] = w
        require(approved, 'No reviewed windows')
        stats = Counter()
        for start, group in windows(packets(path), stats, approved):
            if start not in approved:
                continue
            w = approved.pop(start)
            labels[sid, start] = w['label']
            rows.extend(dict(experiment_id=sid, **row) for row in group)
        require(not approved, f'{sid}: absent or partial windows {list(approved)}')
        lo, hi = float(stats['first']), float(stats['last'])
        require(all(hi < a or lo > b for a,b in ranges[s['environment']]),
                'Overlapping captures in one environment cannot be independent runs')
        ranges[s['environment']].append((lo,hi))
    return sessions, rows, labels


def export(folder=DATA):
    _, rows, _ = decisions(folder)
    require(rows, 'No reviewed rows. Supply verified sessions first.')
    with (folder / CSV.name).open('x', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def check(path):
    folder = path.parent
    sessions, expected, labels = decisions(folder)
    require(expected, 'No verified windows in sessions.json. No reviewed dataset available.')
    with path.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        require(reader.fieldnames == list(FIELDS), 'Unexpected reviewed schema')
        rows = list(reader)
    require(rows and rows == [{k:str(v) for k,v in r.items()} for r in expected],
            'CSV does not exactly reproduce reviewed packets')
    roles = {s['id']: s['role'] for s in sessions}
    counts = {role:dict(Counter(label for (sid,_),label in labels.items() if roles[sid]==role))
              for role in ROLES}
    missing = {role:sorted(set(CLASSES)-set(c)) for role,c in counts.items()}
    env = lambda test: {s['environment'] for s in sessions if (s['role']=='test') == test}
    report = dict(rows=len(rows), windows=len(labels), sessions=len(sessions),
                  windows_per_session=dict(Counter(sid for sid,_ in labels)),
                  mixed_windows=sum(w['mixed'] for s in sessions for w in s['windows']),
                  contract_sha256=digest(DATA.parent/'windows_v1.py'),
                  windows_by_role=counts, missing_classes=missing, valid=not any(missing.values()),
                  held_out_environment=not bool(env(True) & env(False)),
                  csv_sha256=digest(path), manifest_sha256=digest(folder/'sessions.json'),
                  feature_ranges={k:[min(float(r[k]) for r in rows),max(float(r[k]) for r in rows)]
                                  for k in EDGE})
    return report, rows, labels, roles


def gated(path):
    result = check(path)
    saved = json.loads((path.parent/'reviewed_audit.json').read_text())
    require(result[0]['valid'] and saved == result[0], 'Missing coverage or stale audit')
    return result


if __name__ == '__main__':
    export()
