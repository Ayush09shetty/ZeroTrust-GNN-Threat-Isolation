"""Reviewed graph and model entrypoints. Never use deployed paths."""
import json
import os
from collections import defaultdict
from pathlib import Path

from review import DATA, CSV, gated, require
from windows_v1 import CLASSES, EDGE, NODE, digest, graph, windows

ROOT = DATA.parent
GRAPH = ROOT / 'graphs'
RESULT = ROOT / 'results'


def inputs():
    for name, expected in [('ZASO_DATASET', CSV), ('ZASO_GRAPH_DIR', GRAPH), ('ZASO_RESULT_DIR', RESULT)]:
        require(Path(os.environ.get(name, '')).resolve() == expected.resolve()
                and expected.resolve() == expected, f'Set {name} to {expected}')
    return gated(CSV)


def training_graphs(rows, labels):
    import torch
    groups = defaultdict(list)
    for row in rows:
        groups[row['experiment_id'], int(row['timestamp'])].append(row)
    for key, group in groups.items():
        g = graph(group)
        g.experiment_id = key[0]
        g.y = torch.tensor([CLASSES.index(labels[key])])
        yield g


def live_graphs(stream):
    for _, rows in windows(stream):
        yield graph(rows)


def build():
    report, rows, labels, roles = inputs()
    import torch
    graphs = list(training_graphs(rows, labels))
    GRAPH.mkdir(exist_ok=True)
    torch.save(graphs, GRAPH / 'windows.pt')
    metadata = dict(audit=report, roles=roles, edge=EDGE, node=NODE, classes=CLASSES,
                    sha256=digest(GRAPH/'windows.pt'))
    (GRAPH/'metadata.json').write_text(json.dumps(metadata, indent=2))


def train(run, score_saved, final):
    report, rows, labels, roles = inputs()
    metadata = json.loads((GRAPH/'metadata.json').read_text())
    require(metadata['audit'] == report and metadata['roles'] == roles
            and metadata['sha256'] == digest(GRAPH/'windows.pt'), 'Rebuild reviewed graphs')
    require(metadata['edge'] == list(EDGE) and metadata['node'] == list(NODE)
            and metadata['classes'] == list(CLASSES), 'Feature contract changed')
    # Regenerate trusted inputs instead of unpickling an arbitrary graph archive.
    graphs = list(training_graphs(rows, labels))
    key = report['manifest_sha256'][:16] + '-' + report['csv_sha256'][:16]
    directory = RESULT / key
    if final:
        for role in ('validation_a','validation_b'):
            require((directory/role/'metrics.json').exists(), 'Complete development runs first')
        target = directory / 'test'
        target.mkdir(exist_ok=False)
        score_saved(directory/'validation_a', target,
                    [g for g in graphs if roles[g.experiment_id]=='test'], report)
        return
    require(not (directory/'test').exists(), 'Final test already opened')
    for val in ('validation_a','validation_b'):
        split = {'train': [], 'validation': [], 'test': []}
        for sid, role in roles.items():
            split['test' if role=='test' else 'validation' if role==val else 'train'].append(sid)
        output = directory/val
        output.mkdir(parents=True, exist_ok=False)
        (output/'split.json').write_text(json.dumps(split, indent=2))
        run([g.clone() for g in graphs if g.experiment_id in split['train']],
            [g.clone() for g in graphs if g.experiment_id in split['validation']], output, report)
    scores = {val: json.loads((directory/val/'metrics.json').read_text())['macro_f1']
              for val in ('validation_a','validation_b')}
    (directory/'comparison.json').write_text(json.dumps(scores, indent=2))
    print('Validation macro F1', scores)
