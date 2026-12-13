"""Passive candidate inference only. No alerts, host actions or service writes."""
import argparse
import json
import sys
from pathlib import Path
from scapy.utils import PcapReader
import torch
from torch_geometric.data import Batch
from pipeline import live_graphs
from windows_v1 import CLASSES, EDGE, NODE, digest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'gnn-model'))
from train_temporal_gnn import TemporalGNN, normalize_graphs


def receive(socket):
    while True:
        packet = socket.recv()
        if packet is not None:
            yield packet


def load(path):
    state = torch.load(path, map_location='cpu', weights_only=True)
    if (state['edge'] != EDGE or state['node'] != NODE or tuple(state['class_names']) != CLASSES
            or state['audit']['contract_sha256'] != digest(Path(__file__).with_name('windows_v1.py'))):
        raise ValueError('Incompatible feature contract')
    model = TemporalGNN(len(NODE), len(EDGE))
    model.load_state_dict(state['model_state_dict'])
    return model.eval(), state['normalization']


@torch.no_grad()
def predict(stream, model, stats):
    for g in live_graphs(stream):
        normalize_graphs([g], *stats)
        scores = model(Batch.from_data_list([g]))
        if not torch.isfinite(scores).all():
            raise ValueError('Nonfinite prediction')
        yield dict(scope='window', start=g.window_id, end=g.window_id+5,
                   predicted_class=CLASSES[scores.argmax().item()])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('checkpoint', type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--pcap')
    source.add_argument('--interface')
    args = parser.parse_args()
    model, stats = load(args.checkpoint)
    if args.pcap:
        stream = PcapReader(args.pcap)
    else:
        from scapy.all import conf
        stream = conf.L2listen(iface=args.interface)
    try:
        for prediction in predict(stream if args.pcap else receive(stream), model, stats):
            print(json.dumps(prediction), flush=True)
    finally:
        stream.close()
