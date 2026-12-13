"""Identical event-time aggregation for capture replay and shadow inference."""
from collections import Counter
from decimal import Decimal
from hashlib import sha256

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether
from scapy.utils import PcapReader

CLASSES = ('BENIGN', 'RECONNAISSANCE', 'BRUTE_FORCE', 'DOS', 'WEB_ATTACK', 'LATERAL_MOVEMENT')
SECONDS = 5
EDGE = ('source_port', 'destination_port', 'flow_duration', 'total_packets', 'total_bytes',
        'forward_packets', 'backward_packets', 'forward_bytes', 'backward_bytes',
        'packets_per_sec', 'bytes_per_sec', 'tcp_syn', 'tcp_ack', 'tcp_fin',
        'icmp_requests', 'icmp_replies', 'is_tcp', 'is_udp', 'is_icmp')
NODE = ('in_degree', 'out_degree', 'packets', 'bytes', 'unique_peers', 'unique_local_ports')
FIELDS = ('experiment_id', 'timestamp', 'source_ip', 'destination_ip', 'protocol') + EDGE


def digest(path):
    with path.open('rb') as f:
        h = sha256()
        for chunk in iter(lambda: f.read(1048576), b''):
            h.update(chunk)
        return h.hexdigest()


def packets(path):
    with PcapReader(str(path)) as reader:
        yield from reader


def decode(packet):
    ip = packet.payload if isinstance(packet, Ether) else packet
    if not isinstance(ip, IP):
        return None
    kind = {6: TCP, 17: UDP, 1: ICMP}.get(ip.proto)
    if kind is None:
        return None
    layer = ip.payload
    if (ip.frag or ip.flags.MF or not isinstance(layer, kind) or ip.len is None
            or ip.len > len(bytes(ip)) or ip.ihl < 5 or ip.len < 4*ip.ihl + 8
            or kind == TCP and (layer.dataofs < 5 or 4*(ip.ihl + layer.dataofs) > ip.len)
            or kind == UDP and (layer.len < 8 or layer.len > ip.len - 4*ip.ihl)):
        raise ValueError('Fragmented, incomplete or undecoded IPv4 packet')
    if kind == ICMP:
        if layer.type not in (0, 8):
            return None
        ports = (0, 0)  # structural N/A, identified by is_icmp
    else:
        ports = (int(layer.sport), int(layer.dport))
    return kind.__name__, (ip.src, ports[0]), (ip.dst, ports[1]), int(ip.len), layer


def aggregate(start, events):
    flows = {}
    for t, (proto, a, b, size, layer) in events:
        key = proto, min(a, b), max(a, b)
        if key not in flows:
            flows[key] = (a, b, t, Counter())
        src, dst, first, c = flows[key]
        direction = 'forward' if a == src else 'backward'
        c[direction + '_packets'] += 1
        c[direction + '_bytes'] += size
        c['total_packets'] += 1
        c['total_bytes'] += size
        c['flow_duration'] = float(t - first)
        if proto == 'TCP':
            for flag, name in [('S', 'syn'), ('A', 'ack'), ('F', 'fin')]:
                c['tcp_' + name] += int(flag in str(layer.flags))
        if proto == 'ICMP':
            c['icmp_requests' if layer.type == 8 else 'icmp_replies'] += 1
    rows = []
    for (proto, _, _), (src, dst, _, c) in sorted(flows.items()):
        c.update(dict(source_port=src[1], destination_port=dst[1],
                      packets_per_sec=c['total_packets']/SECONDS, bytes_per_sec=c['total_bytes']/SECONDS,
                      is_tcp=int(proto == 'TCP'), is_udp=int(proto == 'UDP'), is_icmp=int(proto == 'ICMP')))
        rows.append(dict(timestamp=start, source_ip=src[0], destination_ip=dst[0],
                         protocol=proto, **{name: c[name] for name in EDGE}))
    return rows


def ordered(stream):
    from heapq import heappop, heappush
    queue = []
    latest = Decimal(0)
    for i, packet in enumerate(stream):
        t = Decimal(str(packet.time))
        if not t.is_finite() or t <= 0:
            raise ValueError('Invalid clock')
        latest = max(latest, t)
        heappush(queue, (t, i, packet))
        while queue and queue[0][0] <= latest - Decimal('0.25'):
            yield heappop(queue)[2]
    while queue:
        yield heappop(queue)[2]


def windows(stream, stats=None, approved=None):
    """Yield only windows bracketed by observed capture timestamps. Reject clock regressions."""
    stats = Counter() if stats is None else stats
    previous = start = None
    events = []
    for packet in ordered(stream):
        t = Decimal(str(packet.time))
        if not t.is_finite() or t <= 0 or previous is not None and t < previous:
            raise ValueError('Invalid or out-of-order capture timestamp')
        if previous is None:
            stats['first'] = str(t)
            start = int(t) // SECONDS * SECONDS
            complete = t == start
        previous = t
        stats['last'] = str(t)
        stats['packets'] += 1
        if t >= start + SECONDS:
            if complete and events:
                if approved and start in approved:
                    w = approved[start]
                    if not any(Decimal(str(w['event_start'])) <= time < Decimal(str(w['event_end']))
                               and a[0] == w['source'] and b[0] == w['target']
                               for time, (_, a, b, _, _) in events):
                        raise ValueError(f'No supporting packet at {start}')
                yield start, aggregate(start, events)
            start = int(t) // SECONDS * SECONDS
            complete = True
            events = []
        decoded = decode(packet)
        if decoded:
            events.append((t, decoded))
            stats['supported'] += 1
    # No closing watermark for the last window.


def graph(rows):
    import torch
    from torch_geometric.data import Data
    if len({r['timestamp'] for r in rows}) != 1:
        raise ValueError('Expected one nonempty window')
    nodes = sorted({r[k] for r in rows for k in ('source_ip', 'destination_ip')})
    ids = {ip: i for i, ip in enumerate(nodes)}
    edges, attrs = [], []
    counts = [[0]*4 for ip in nodes]
    peers, ports = [set() for ip in nodes], [set() for ip in nodes]
    for row in rows:
        a, b = ids[row['source_ip']], ids[row['destination_ip']]
        edges.append([a, b])
        attrs.append([float(row[k]) for k in EDGE])
        for i, j, direction, port in [(a,b,1,'source_port'), (b,a,0,'destination_port')]:
            counts[i][direction] += 1
            counts[i][2] += int(row['total_packets'])
            counts[i][3] += int(row['total_bytes'])
            peers[i].add(j)
            if row['protocol'] != 'ICMP':
                ports[i].add(int(row[port]))
    x = [c + [len(peers[i]), len(ports[i])] for i,c in enumerate(counts)]
    data = Data(x=torch.tensor(x, dtype=torch.float32),
                edge_index=torch.tensor(edges, dtype=torch.long).t().contiguous(),
                edge_attr=torch.tensor(attrs, dtype=torch.float32),
                window_id=int(rows[0]['timestamp']))
    if not torch.isfinite(data.x).all() or not torch.isfinite(data.edge_attr).all():
        raise ValueError('Nonfinite graph')
    return data

