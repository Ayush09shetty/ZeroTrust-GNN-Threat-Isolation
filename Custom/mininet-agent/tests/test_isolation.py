import copy
import importlib.util
import json
import os
import unittest
from pathlib import Path
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location('mininet_isolation', Path(__file__).resolve().parents[1] / 'mininet_isolation.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class Host:
    def __init__(self, name, pid, address, namespace=True):
        self.name, self.pid, self.address, self.inNamespace = name, pid, address, namespace
        self.interface = SimpleNamespace(name=name+'-eth0', node=self, IP=lambda: self.address)
    def intfList(self):
        return [self.interface]

class Kernel:
    def __init__(self):
        self.tables = {101: {'foreign': {'nftables': [{'table': {'family': 'netdev', 'name': 'foreign'}}]}}, 102: {}}
        self.calls = []
        self.addresses = {101: '10.10.10.11', 102: '10.10.10.12'}
    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        assert argv[:1] == ['nsenter'] and argv[2] == '--'
        assert 'shell' not in kwargs
        pid = int(argv[1].split('/')[2])
        cmd = argv[3:]
        state = self.tables.setdefault(pid, {})
        output = {}
        if cmd[:2] == ['ip', '-j']:
            output = [{'addr_info': [{'local': self.addresses.get(pid)}]}]
        elif cmd == ['nft', '-j', 'list', 'tables']:
            output = {'nftables': [{'table': {'family': 'netdev', 'name': name}} for name in state]}
        elif cmd[:5] == ['nft', '-j', 'list', 'table', 'netdev']:
            output = state[cmd[5]]
        elif cmd == ['nft', '-j', '-f', '-']:
            for operation in json.loads(kwargs['input'])['nftables']:
                if 'delete' in operation:
                    del state[operation['delete']['table']['name']]
                else:
                    item = operation['add']
                    if 'table' in item:
                        state[item['table']['name']] = {'nftables': [{'table': item['table']}]}
                    else:
                        record = next(iter(item.values()))
                        state[record['table']]['nftables'].append(item)
        else:
            raise AssertionError(cmd)
        return SimpleNamespace(returncode=0, stdout=json.dumps(output), stderr='')

class IsolationTest(unittest.TestCase):
    def setUp(self):
        self.pc1, self.pc2 = Host('pc1',101,'10.10.10.11'), Host('pc2',102,'10.10.10.12')
        switch = SimpleNamespace(name='s2')
        def link(host):
            return SimpleNamespace(intf1=host.interface, intf2=SimpleNamespace(node=switch))
        self.net = SimpleNamespace(hosts=[self.pc1,self.pc2],switches=[switch],links=[link(self.pc1),link(self.pc2)])
        self.kernel = Kernel()
        self.executor = module.EndpointIsolation(self.net, self.kernel, namespace_id=lambda pid: 9999 if pid==os.getpid() else pid)
    def test_isolate_both_directions_without_touching_other_rules(self):
        foreign = copy.deepcopy(self.kernel.tables[101]['foreign'])
        other = copy.deepcopy(self.kernel.tables[102])
        result = self.executor.execute('isolate','10.10.10.11')
        self.assertTrue(result['verified'])
        owned = next(v for k,v in self.kernel.tables[101].items() if k!='foreign')
        self.assertEqual({r['chain']['hook'] for r in owned['nftables'] if 'chain' in r},{'ingress','egress'})
        self.assertEqual(self.kernel.tables[101]['foreign'],foreign)
        self.assertEqual(self.kernel.tables[102],other)
        self.assertTrue(all('/101/' in call[0][1] for call in self.kernel.calls))
    def test_release_removes_only_owned_table(self):
        before = copy.deepcopy(self.kernel.tables)
        self.executor.execute('isolate','10.10.10.11')
        self.executor.execute('release','10.10.10.11')
        self.assertEqual(self.kernel.tables,before)
        self.executor.execute('release','10.10.10.11')
        self.assertEqual(self.kernel.tables,before)
    def test_duplicate_isolation_does_not_add_rules(self):
        self.executor.execute('isolate','10.10.10.11')
        before=copy.deepcopy(self.kernel.tables)
        self.executor.execute('isolate','10.10.10.11')
        self.assertEqual(self.kernel.tables,before)
        self.assertEqual(sum(c[0][-4:]==['nft','-j','-f','-'] for c in self.kernel.calls),1)
    def test_unknown_ip_and_injection_do_not_change_anything(self):
        for ip in ['192.168.1.3','10.10.10.99','10.10.10.11; reboot']:
            with self.assertRaises(ValueError): self.executor.execute('isolate',ip)
        self.assertEqual(self.kernel.calls,[])
    def test_root_namespace_and_multihomed_nodes_rejected(self):
        self.pc1.inNamespace=False
        with self.assertRaises(ValueError): self.executor.execute('isolate',self.pc1.address)
        self.pc1.inNamespace=True
        self.executor.namespace_id=lambda pid: 1
        with self.assertRaises(ValueError): self.executor.execute('isolate',self.pc1.address)
        self.executor.namespace_id=lambda pid: pid
        self.net.links.append(self.net.links[0])
        with self.assertRaises(ValueError): self.executor.execute('isolate',self.pc1.address)
        self.assertEqual(self.kernel.calls,[])
    def test_changed_ip_does_not_change_rules(self):
        self.kernel.addresses[101]='10.10.10.88'
        with self.assertRaises(ValueError): self.executor.execute('isolate',self.pc1.address)
        self.assertFalse(any('-f' in c[0] for c in self.kernel.calls))
    def test_foreign_rule_in_owned_table_prevents_release(self):
        self.executor.execute('isolate',self.pc1.address)
        owned=next(v for k,v in self.kernel.tables[101].items() if k!='foreign')
        owned['nftables'].append({'rule':{'chain':'unrelated','expr':[{'accept':None}]}})
        before=copy.deepcopy(self.kernel.tables)
        with self.assertRaises(RuntimeError): self.executor.execute('release',self.pc1.address)
        self.assertEqual(self.kernel.tables,before)
    def test_nft_109_missing_json_device_uses_verified_text_binding(self):
        original = self.executor._call
        text = '\n'.join(f'chain isolate_{hook} {{ type filter hook {hook} device "pc1-eth0" priority -500; policy accept; drop comment "owner" }}' for hook in ('ingress', 'egress'))
        reads = []
        def omitted_device(pid, *args, **kwargs):
            if kwargs.get('raw'):
                reads.append(args)
                return text
            result = original(pid, *args, **kwargs)
            if args[:4] == ('nft', '-j', 'list', 'table'):
                result = copy.deepcopy(result)
                for item in result['nftables']:
                    if 'chain' in item: item['chain'].pop('dev', None)
            return result
        self.executor._call = omitted_device
        self.executor.execute('isolate', self.pc1.address)
        self.executor.execute('release', self.pc1.address)
        self.assertTrue(reads)
        self.assertEqual(set(self.kernel.tables[101]), {'foreign'})

    def test_text_fallback_does_not_guess_missing_or_wrong_binding(self):
        self.assertEqual(self.executor._text_bindings('chain isolate_ingress { type filter hook ingress priority -500; policy accept; }'), {})
        self.assertEqual(self.executor._text_bindings('chain isolate_ingress { type filter hook ingress device "pc1-eth0" priority 0; policy accept; }'), {})
        self.executor.execute('isolate', self.pc1.address)
        original = self.executor._call
        def wrong_device(pid, *args, **kwargs):
            if kwargs.get('raw'):
                return '\n'.join(f'chain isolate_{hook} {{ type filter hook {hook} device "other-eth0" priority -500; policy accept; }}' for hook in ('ingress', 'egress'))
            result=original(pid,*args,**kwargs)
            if args[:4] == ('nft','-j','list','table'):
                result=copy.deepcopy(result)
                for item in result['nftables']:
                    if 'chain' in item: item['chain'].pop('dev',None)
            return result
        self.executor._call=wrong_device
        before=copy.deepcopy(self.kernel.tables)
        with self.assertRaisesRegex(RuntimeError, 'chain verification failed'):
            self.executor.execute('release',self.pc1.address)
        self.assertEqual(self.kernel.tables,before)

    def test_missing_verified_rule_fails(self):
        original=self.executor._existing
        calls=0
        def damaged(*args):
            nonlocal calls
            calls+=1
            result=original(*args)
            return None if calls==2 else result
        self.executor._existing=damaged
        with self.assertRaises(RuntimeError): self.executor.execute('isolate',self.pc1.address)

if __name__=='__main__':unittest.main()
