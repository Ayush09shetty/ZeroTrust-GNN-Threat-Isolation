import json
import tempfile
import unittest
from pathlib import Path
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap
import torch
from review import check, export, decisions, CSV
from pipeline import training_graphs, live_graphs
from windows_v1 import windows, digest, packets
from shadow import predict
from train_temporal_gnn import save_metrics

A, B = '192.0.2.1', '192.0.2.2'


def packet(t, layer, reverse=False):
    src, dst = (B, A) if reverse else (A, B)
    p = Ether(bytes(Ether(src='00:00:00:00:00:01',dst='00:00:00:00:00:02') /
                    IP(src=src,dst=dst) / layer))
    p.time = t
    return p


def sample():
    return [packet(99, ICMP()), packet(100, TCP(sport=1234,dport=80,flags='S')),
            packet(101, TCP(sport=80,dport=1234,flags='SA'), True),
            packet(100.95, UDP(sport=1234,dport=80)),
            packet(105, TCP(sport=80,dport=1234,flags='A'), True), packet(110, ICMP())]


class TestReview(unittest.TestCase):
    def test_error_reporting(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            save_metrics(dict(y_true=[0,1,4,1], y_pred=[1,0,1,4], experiment_ids=['a','a','b','b'],
                              window_ids=[5,10,5,10], macro_f1=0.), root)
            metrics = json.loads((root/'metrics.json').read_text())
            self.assertEqual(list(metrics['errors'].values()), [1,1,1,1])
            self.assertEqual(metrics['experiments']['b']['windows'], 2)
            self.assertEqual(metrics['report']['RECONNAISSANCE']['support'], 2)

    def test_windows(self):
        (start, rows), (next_start, more) = windows(sample())
        self.assertEqual((start,next_start,len(rows)), (100,105,2))
        row = rows[0]
        self.assertEqual([row[k] for k in ('forward_packets','backward_packets','total_bytes',
                                          'flow_duration','bytes_per_sec','tcp_syn','tcp_ack')],
                         [1,1,80,1,16,2,1])
        self.assertEqual(more[0]['source_ip'], B)
        self.assertEqual(more[0]['flow_duration'], 0)
        with self.assertRaises(ValueError):
            list(windows(sample()+[packet(98, ICMP())]))

    def test_review_gate(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            path = root/'test.pcap'
            wrpcap(str(path), sample())
            log = root/'events'
            log.write_text('Unit fixture only')
            w = dict(start=100, source=A, target=B, event_start=100, event_end=101,
                     mixed=True, verified=True, reference='fixture', label='BENIGN')
            session = dict(id='unit', role='train', reviewer='fixture', environment='fixture',
                           capture_point='fixture', independent=True, scenario='fixture',
                           evidence=log.name, evidence_sha256=digest(log), pcap=path.name,
                           sha256=digest(path), windows=[w])
            manifest = root/'sessions.json'
            manifest.write_text(json.dumps([session]))
            export(root)
            csv = root/CSV.name
            report, rows, labels, _ = check(csv)
            self.assertFalse(report['valid'])
            self.assertNotIn('attack_type', rows[0])
            g, = training_graphs(rows, labels)
            live = next(live_graphs(packets(path)))
            for k in ('x','edge_index','edge_attr'):
                self.assertTrue(torch.equal(g[k], live[k]))
            stats = [torch.zeros_like(g.x[0]),torch.ones_like(g.x[0]),
                     torch.zeros_like(g.edge_attr[0]),torch.ones_like(g.edge_attr[0])]
            result = next(predict(packets(path), lambda batch: torch.ones((1,6)), stats))
            self.assertEqual(set(result), {'scope','start','end','predicted_class'})
            csv.write_text(csv.read_text().replace('1234',''))
            with self.assertRaises(ValueError):
                check(csv)
            for changes in [dict(verified=False), dict(start=101), dict(target='192.0.2.5'),
                            dict(label='UNKNOWN'),dict(event_start=100.1,event_end=100.2)]:
                session['windows'] = [{**w, **changes}]
                manifest.write_text(json.dumps([session]))
                with self.assertRaises(ValueError):
                    decisions(root)
            session['windows'] = [w,w]
            manifest.write_text(json.dumps([session]))
            with self.assertRaises(ValueError):
                decisions(root)
