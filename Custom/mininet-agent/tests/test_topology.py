"""Run with python3 -m unittest discover -s Custom/mininet-agent/tests."""
import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace

path = Path(__file__).resolve().parents[1] / 'mininet_export.py'
spec = importlib.util.spec_from_file_location('mininet_export', path)
export = importlib.util.module_from_spec(spec)
spec.loader.exec_module(export)

class TopologyExportTest(unittest.TestCase):
    def test_ipless_switch_and_multihomed_router_keep_actual_links(self):
        class Node:
            def __init__(self, name, ips):
                self.name, self.ips = name, ips
            def intfList(self):
                return [SimpleNamespace(IP=lambda ip=ip: ip) for ip in self.ips]
        class Interface:
            def __init__(self, node, name):
                self.node, self.name = node, name
            def __str__(self):
                return self.name
        pc = Node('pc1', ['10.10.10.11'])
        router = Node('r1', ['10.10.10.1', '10.10.20.1'])
        switch = Node('s2', [])
        links = [SimpleNamespace(intf1=Interface(pc, 'pc1-eth0'), intf2=Interface(switch, 's2-eth1')), SimpleNamespace(intf1=Interface(router, 'r1-eth0'), intf2=Interface(switch, 's2-eth2'))]
        net = SimpleNamespace(hosts=[pc, router], switches=[switch], controllers=[], links=links)
        result = export.snapshot(net)
        nodes = {n['id']: n for n in result['nodes']}
        self.assertEqual(nodes['mininet:s2']['type'], 'switch')
        self.assertIsNone(nodes['mininet:s2']['ip'])
        self.assertEqual(nodes['mininet:r1']['ips'], ['10.10.10.1', '10.10.20.1'])
        self.assertEqual([(e['source'], e['target']) for e in result['links']], [('mininet:pc1', 'mininet:s2'), ('mininet:r1', 'mininet:s2')])
        self.assertEqual(result, export.snapshot(net))

if __name__ == '__main__':
    unittest.main()
