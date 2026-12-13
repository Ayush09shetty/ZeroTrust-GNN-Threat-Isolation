"""Endpoint-only netdev isolation, called exclusively inside live Mininet IPC."""
import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess


class EndpointIsolation:
    def __init__(self, net, run=subprocess.run, namespace_id=None):
        self.net = net
        self.run = run
        self.namespace_id = namespace_id or (lambda pid: os.stat(f'/proc/{pid}/ns/net').st_ino)

    def _resolve(self, value):
        address = str(ipaddress.ip_address(value))
        matches = []
        for host in self.net.hosts:
            interfaces = [i for i in host.intfList() if i.name != 'lo']
            if any(i.IP() == address for i in interfaces):
                matches.append((host, interfaces))
        if len(matches) != 1:
            raise ValueError('IP must resolve to exactly one active Mininet endpoint')
        host, interfaces = matches[0]
        # A leaf namespace is required: never isolate a router, switch, or the
        # multihomed monitoring node that services the rest of the topology.
        links = [link for link in self.net.links if host in (link.intf1.node, link.intf2.node)]
        if not getattr(host, 'inNamespace', False) or len(interfaces) != 1 or len(links) != 1:
            raise ValueError('Target is infrastructure, not an isolated Mininet leaf endpoint')
        peer = links[0].intf2.node if links[0].intf1.node is host else links[0].intf1.node
        if peer not in self.net.switches:
            raise ValueError('Endpoint must attach directly to a live Mininet switch')
        pid = int(host.pid)
        if self.namespace_id(pid) == self.namespace_id(os.getpid()):
            raise ValueError('Refusing to change the VM/root network namespace')
        return host, pid, interfaces[0].name, address

    def _call(self, pid, *args, payload=None, raw=False):
        result = self.run(['nsenter', f'--net=/proc/{pid}/ns/net', '--', *args],
                          input=json.dumps(payload) if payload is not None else None,
                          text=True, capture_output=True, timeout=6, check=False)
        if result.returncode:
            raise RuntimeError('Namespace rule operation failed: ' + (result.stderr or '')[:240])
        if raw:
            return result.stdout
        return json.loads(result.stdout) if result.stdout.strip() else {}

    def _existing(self, pid, table):
        listing = self._call(pid, 'nft', '-j', 'list', 'tables')
        exists = any(row.get('table', {}).get('family') == 'netdev' and row['table'].get('name') == table for row in listing.get('nftables', []))
        if not exists:
            return None
        data = self._call(pid, 'nft', '-j', 'list', 'table', 'netdev', table)
        chains = [item['chain'] for item in data.get('nftables', []) if 'chain' in item]
        if any('dev' not in chain for chain in chains):
            # nft 1.0.9 omits device bindings in JSON output. Verify their
            # explicit text representation; never infer an omitted binding.
            text = self._call(pid, 'nft', '-y', 'list', 'table', 'netdev', table, raw=True)
            bindings = self._text_bindings(text)
            for chain in chains:
                if 'dev' not in chain and chain.get('name') in bindings:
                    chain['dev'] = bindings[chain['name']]
        return data

    @staticmethod
    def _text_bindings(text):
        bindings = {}
        for match in re.finditer(r'\bchain\s+(isolate_(?:ingress|egress))\s*\{([^{}]*)\}', text):
            name, body = match.groups()
            # Restrict fallback to the exact base-chain configuration we own.
            header = re.search(r'\btype\s+filter\s+hook\s+(ingress|egress)\s+device\s+("(?:[^"\\]|\\.)*"|[a-zA-Z0-9_.:-]+)\s+priority\s+-500\s*;\s*policy\s+accept\s*;', body)
            if header and name == 'isolate_' + header.group(1) and name not in bindings:
                devices = shlex.split(header.group(2))
                if len(devices) == 1:
                    bindings[name] = devices[0]
        return bindings

    @staticmethod
    def _verify(data, table, tag, device):
        tables, chains, rules = [], [], []
        for item in data.get('nftables', []):
            if 'metainfo' in item:
                continue
            if set(item) == {'table'}: tables.append(item['table'])
            elif set(item) == {'chain'}: chains.append(item['chain'])
            elif set(item) == {'rule'}: rules.append(item['rule'])
            else: raise RuntimeError('Unexpected objects in isolation table; refusing to alter them')
        if len(tables) != 1 or tables[0].get('name') != table or tables[0].get('family') != 'netdev' or tables[0].get('comment') != tag:
            raise RuntimeError('Isolation table ownership mismatch')
        if len(chains) != 2 or len(rules) != 2:
            raise RuntimeError('Isolation table contents differ from owned rules')
        for hook in ('ingress', 'egress'):
            name = 'isolate_' + hook
            matching = [c for c in chains if c.get('name') == name]
            if len(matching) != 1:
                raise RuntimeError('Missing isolation chain')
            chain = matching[0]
            if isinstance(chain.get('dev'), list) and len(chain['dev']) == 1:
                chain = dict(chain, dev=chain['dev'][0])
            expected = {'family': 'netdev', 'table': table, 'type': 'filter', 'hook': hook, 'dev': device, 'prio': -500, 'policy': 'accept'}
            mismatches = {key: {'expected': value, 'actual': chain.get(key)}
                          for key, value in expected.items() if chain.get(key) != value}
            if mismatches:
                raise RuntimeError('Isolation chain verification failed: ' + json.dumps(mismatches, sort_keys=True))
            matching = [r for r in rules if r.get('chain') == name]
            if len(matching) != 1 or any(matching[0].get(k) != v for k, v in {'family': 'netdev', 'table': table, 'comment': tag, 'expr': [{'drop': None}]}.items()):
                raise RuntimeError('Isolation drop rule verification failed')

    def execute(self, action, value):
        if action not in {'isolate', 'release'}:
            raise ValueError('Unsupported endpoint action')
        host, pid, device, address = self._resolve(value)
        # Validate the cached Mininet IP against the current kernel interface.
        addresses = self._call(pid, 'ip', '-j', 'address', 'show', 'dev', device)
        if not any(info.get('local') == address for row in addresses for info in row.get('addr_info', [])):
            raise ValueError('Requested IP is no longer assigned to this Mininet endpoint')
        token = hashlib.sha256(host.name.encode()).hexdigest()[:16]
        table = 'mnagent_' + token
        tag = 'mininet-agent:isolation:v1:' + token
        existing = self._existing(pid, table)
        if existing is not None:
            self._verify(existing, table, tag, device)
        if action == 'isolate':
            if existing is None:
                commands = [{'add': {'table': {'family': 'netdev', 'name': table, 'comment': tag}}}]
                for hook in ('ingress', 'egress'):
                    chain = 'isolate_' + hook
                    commands += [
                        {'add': {'chain': {'family': 'netdev', 'table': table, 'name': chain, 'type': 'filter', 'hook': hook, 'prio': -500, 'dev': device, 'policy': 'accept'}}},
                        {'add': {'rule': {'family': 'netdev', 'table': table, 'chain': chain, 'expr': [{'drop': None}], 'comment': tag}}},
                    ]
                # nft applies the whole JSON batch atomically.
                self._call(pid, 'nft', '-j', '-f', '-', payload={'nftables': commands})
            self._verify(self._existing(pid, table) or {}, table, tag, device)
        else:
            if existing is not None:
                self._call(pid, 'nft', '-j', '-f', '-', payload={'nftables': [{'delete': {'table': {'family': 'netdev', 'name': table}}}]})
            if self._existing(pid, table) is not None:
                raise RuntimeError('Isolation table removal verification failed')
        return {'host': host.name, 'ip': address, 'action': action, 'verified': True}
