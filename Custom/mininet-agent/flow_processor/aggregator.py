import math
import statistics
from collections import defaultdict
from packet_capture.measurements import HTTP_FIELDS
import threading
import time
from utils.logger import agent_logger


def _safe_stats(values):
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    if len(values) == 1:
        v = float(values[0])
        return v, 0.0, v, v
    return (
        float(statistics.mean(values)),
        float(statistics.pstdev(values)),
        float(max(values)),
        float(min(values)),
    )


def _safe_rate(value, duration_seconds):
    if duration_seconds <= 0:
        return 0.0
    return float(value) / float(duration_seconds)


class FlowAggregator:
    def __init__(self, raw_queue, api_client, interval=20):
        self.raw_queue = raw_queue
        self.api_client = api_client
        # Packet-time tumbling windows are independent of the old upload interval.
        self.interval = min(float(interval), 1.0)
        self.window_seconds = 5.0
        self.window_origin = None
        self.pending_batches = []
        self.lock = threading.RLock()
        self.active_flows = {}
        self.orientations = {}
        self.flow_timeout = self.window_seconds  # compatibility; window end determines export
        self.running = False
        self.thread = None

    def _new_flow_state(self, pkt):
        ts = float(pkt["timestamp"])
        return {
            "interface": pkt.get("interface", "Wi-Fi"),
            "src_ip": pkt["src_ip"],
            "dst_ip": pkt["dst_ip"],
            "src_port": int(pkt.get("src_port", 0)),
            "dst_port": int(pkt.get("dst_port", 0)),
            "protocol_num": int(pkt.get("protocol_number", 0)),
            "window_id": int((ts-self.window_origin)//self.window_seconds),
            "icmp_requests": 0, "icmp_replies": 0, "icmp_available": True,
            "http_events": [], "http_available": True, "http_reasons": set(),
            "http_pending": {}, "source_ports": set(), "ssh_syns": set(), "http_statuses": set(), "ssh_confirmed": False,
            "measurements_complete": True, "tcp_available": True, "ports_available": True,
            "first_ts": ts,
            "last_ts": ts,
            "packet_times": [],
            "packet_lengths": [],
            "fwd_lengths": [],
            "bwd_lengths": [],
            "fwd_times": [],
            "bwd_times": [],
            "fwd_packets": 0,
            "bwd_packets": 0,
            "fwd_bytes": 0,
            "bwd_bytes": 0,
            "fwd_header_length": 0,
            "bwd_header_length": 0,
            "fwd_psh_flags": 0,
            "bwd_psh_flags": 0,
            "fwd_urg_flags": 0,
            "bwd_urg_flags": 0,
            "flags": {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0, "U": 0, "C": 0, "E": 0},
            "init_win_fwd": 0,
            "init_win_bwd": 0,
            "act_data_pkt_fwd": 0,
            "min_seg_size_fwd": None,
            "active_periods": [],
            "idle_periods": [],
            "current_active_start": ts,
            "last_active_pkt_ts": ts,
            "fwd_bulk": {"bytes": 0, "packets": 0, "duration": 0.0, "count": 0, "streak_pkts": 0, "streak_bytes": 0, "streak_start": None, "streak_last": None},
            "bwd_bulk": {"bytes": 0, "packets": 0, "duration": 0.0, "count": 0, "streak_pkts": 0, "streak_bytes": 0, "streak_start": None, "streak_last": None},
        }

    def _flow_key(self, pkt):
        return (
            pkt["src_ip"],
            int(pkt.get("src_port", 0)),
            pkt["dst_ip"],
            int(pkt.get("dst_port", 0)),
            int(pkt.get("protocol_number", 0)),
        )

    def _update_bulk(self, bulk, pkt_ts, payload_len):
        if payload_len <= 0:
            return

        if bulk["streak_start"] is None:
            bulk["streak_start"] = pkt_ts
            bulk["streak_last"] = pkt_ts
            bulk["streak_pkts"] = 1
            bulk["streak_bytes"] = payload_len
            return

        if (pkt_ts - bulk["streak_last"]) <= 1.0:
            bulk["streak_pkts"] += 1
            bulk["streak_bytes"] += payload_len
            bulk["streak_last"] = pkt_ts
            return

        if bulk["streak_pkts"] >= 4:
            bulk["count"] += 1
            bulk["packets"] += bulk["streak_pkts"]
            bulk["bytes"] += bulk["streak_bytes"]
            bulk["duration"] += max(bulk["streak_last"] - bulk["streak_start"], 0.0)

        bulk["streak_start"] = pkt_ts
        bulk["streak_last"] = pkt_ts
        bulk["streak_pkts"] = 1
        bulk["streak_bytes"] = payload_len

    def _close_bulk(self, bulk):
        if bulk["streak_pkts"] >= 4 and bulk["streak_start"] is not None and bulk["streak_last"] is not None:
            bulk["count"] += 1
            bulk["packets"] += bulk["streak_pkts"]
            bulk["bytes"] += bulk["streak_bytes"]
            bulk["duration"] += max(bulk["streak_last"] - bulk["streak_start"], 0.0)

    def process_queue(self):
        packets = []
        while self.raw_queue:
            packets.append(self.raw_queue.popleft())
        for pkt in sorted(packets, key=lambda packet: packet['timestamp']):
            if self.window_origin is None:
                self.window_origin = float(pkt['timestamp'])
            window_id = math.floor((float(pkt['timestamp'])-self.window_origin)/self.window_seconds)

            endpoints = tuple(sorted(((pkt['src_ip'], int(pkt.get('src_port',0))), (pkt['dst_ip'],int(pkt.get('dst_port',0))))))
            socket_key = endpoints + (int(pkt['protocol_number']),)
            origin = self.orientations.setdefault(socket_key, (pkt['src_ip'], int(pkt.get('src_port',0)), pkt['dst_ip'], int(pkt.get('dst_port',0)), int(pkt['protocol_number'])))
            key = (window_id,) + origin
            direction = 'fwd' if (pkt['src_ip'], int(pkt.get('src_port',0))) == origin[:2] else 'bwd'
            if key not in self.active_flows:
                initial = dict(pkt, src_ip=origin[0], src_port=origin[1], dst_ip=origin[2], dst_port=origin[3])
                self.active_flows[key] = self._new_flow_state(initial)

            flow = self.active_flows[key]
            pkt_ts = float(pkt["timestamp"])
            pkt_bytes = int(pkt.get("bytes", 0))
            payload_len = int(pkt.get("payload_len", 0))
            ip_header = int(pkt.get("ip_header_len", 0))
            tcp_header = int(pkt.get("tcp_header_len", 0))
            total_header = ip_header + tcp_header

            gap = pkt_ts - flow["last_active_pkt_ts"]
            if gap > 1.0:
                flow["active_periods"].append(max(flow["last_active_pkt_ts"] - flow["current_active_start"], 0.0))
                flow["idle_periods"].append(gap)
                flow["current_active_start"] = pkt_ts

            flow["last_active_pkt_ts"] = pkt_ts
            flow["first_ts"] = min(flow["first_ts"], pkt_ts)
            flow["last_ts"] = max(flow["last_ts"], pkt_ts)
            required = ('icmp_available', 'http_available', 'http_events', 'tcp_seq')
            flow['measurements_complete'] &= all(field in pkt for field in required)
            flow['tcp_available'] &= pkt.get('tcp_available', False)
            flow['ports_available'] &= pkt.get('ports_available', False)
            flow['icmp_available'] &= pkt.get('icmp_available', False)
            flow['icmp_requests'] += int(pkt.get('icmp_type') == 8)
            flow['icmp_replies'] += int(pkt.get('icmp_type') == 0)
            flow['http_available'] &= pkt.get('http_available', False)
            flow['http_events'].extend(pkt.get('http_events', []))
            status = pkt.get('http_measurement_status', 'unavailable')
            flow['http_statuses'].add(status)
            if status == 'not_applicable_confirmed_ssh':
                flow['ssh_confirmed'] = True
            if pkt.get('http_unavailable_reason') and not pkt.get('http_available'):
                flow['http_reasons'].add(pkt['http_unavailable_reason'])
            sender = (pkt['src_ip'], pkt.get('src_port', 0))
            flow['http_pending'][sender] = pkt.get('http_pending', False)
            if direction == 'fwd' and pkt.get('protocol_number') in (6,17):
                flow['source_ports'].add(pkt['src_port'])
            if pkt.get('protocol_number') == 6 and pkt.get('dst_port') == 22 and 'S' in str(pkt.get('tcp_flags','')) and 'A' not in str(pkt.get('tcp_flags','')):
                flow['ssh_syns'].add((pkt['src_ip'], pkt['src_port'], pkt.get('tcp_seq')))
            flow["packet_times"].append(pkt_ts)
            flow["packet_lengths"].append(pkt_bytes)

            flags = str(pkt.get("tcp_flags", ""))
            for flag in flow["flags"]:
                if flag in flags:
                    flow["flags"][flag] += 1

            if direction == "fwd":
                flow["fwd_packets"] += 1
                flow["fwd_bytes"] += pkt_bytes
                flow["fwd_lengths"].append(pkt_bytes)
                flow["fwd_times"].append(pkt_ts)
                flow["fwd_header_length"] += total_header
                if "P" in flags:
                    flow["fwd_psh_flags"] += 1
                if "U" in flags:
                    flow["fwd_urg_flags"] += 1
                if payload_len > 0:
                    flow["act_data_pkt_fwd"] += 1
                    flow["min_seg_size_fwd"] = payload_len if flow["min_seg_size_fwd"] is None else min(flow["min_seg_size_fwd"], payload_len)
                if flow["init_win_fwd"] == 0:
                    flow["init_win_fwd"] = int(pkt.get("tcp_window", 0))
                self._update_bulk(flow["fwd_bulk"], pkt_ts, payload_len)
            else:
                flow["bwd_packets"] += 1
                flow["bwd_bytes"] += pkt_bytes
                flow["bwd_lengths"].append(pkt_bytes)
                flow["bwd_times"].append(pkt_ts)
                flow["bwd_header_length"] += total_header
                if "P" in flags:
                    flow["bwd_psh_flags"] += 1
                if "U" in flags:
                    flow["bwd_urg_flags"] += 1
                if flow["init_win_bwd"] == 0:
                    flow["init_win_bwd"] = int(pkt.get("tcp_window", 0))
                self._update_bulk(flow["bwd_bulk"], pkt_ts, payload_len)

    def _iat(self, timestamps):
        if len(timestamps) < 2:
            return []
        ordered = sorted(timestamps)
        return [ordered[i] - ordered[i - 1] for i in range(1, len(ordered))]

    def _flow_to_payload(self, flow):
        self._close_bulk(flow["fwd_bulk"])
        self._close_bulk(flow["bwd_bulk"])

        flow_duration_s = max(flow["last_ts"] - flow["first_ts"], 0.0)
        flow_duration = round(flow_duration_s * 1_000_000)

        total_packets = flow["fwd_packets"] + flow["bwd_packets"]
        total_bytes = flow["fwd_bytes"] + flow["bwd_bytes"]

        fwd_mean, fwd_std, fwd_max, fwd_min = _safe_stats(flow["fwd_lengths"])
        bwd_mean, bwd_std, bwd_max, bwd_min = _safe_stats(flow["bwd_lengths"])
        pkt_mean, pkt_std, pkt_max, pkt_min = _safe_stats(flow["packet_lengths"])

        flow_iats = self._iat(flow["packet_times"])
        fwd_iats = self._iat(flow["fwd_times"])
        bwd_iats = self._iat(flow["bwd_times"])

        flow_iat_mean, flow_iat_std, flow_iat_max, flow_iat_min = _safe_stats(flow_iats)
        fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min = _safe_stats(fwd_iats)
        bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min = _safe_stats(bwd_iats)

        active_mean, active_std, active_max, active_min = _safe_stats(flow["active_periods"] + [max(flow["last_active_pkt_ts"] - flow["current_active_start"], 0.0)])
        idle_mean, idle_std, idle_max, idle_min = _safe_stats(flow["idle_periods"])

        down_up_ratio = float(flow["bwd_packets"]) / float(flow["fwd_packets"]) if flow["fwd_packets"] > 0 else 0.0
        avg_pkt_size = float(total_bytes) / float(total_packets) if total_packets > 0 else 0.0

        fwd_bulk = flow["fwd_bulk"]
        bwd_bulk = flow["bwd_bulk"]

        fwd_avg_bytes_bulk = float(fwd_bulk["bytes"]) / float(fwd_bulk["count"]) if fwd_bulk["count"] > 0 else 0.0
        fwd_avg_pkts_bulk = float(fwd_bulk["packets"]) / float(fwd_bulk["count"]) if fwd_bulk["count"] > 0 else 0.0
        fwd_avg_bulk_rate = float(fwd_bulk["bytes"]) / float(fwd_bulk["duration"]) if fwd_bulk["duration"] > 0 else 0.0

        bwd_avg_bytes_bulk = float(bwd_bulk["bytes"]) / float(bwd_bulk["count"]) if bwd_bulk["count"] > 0 else 0.0
        bwd_avg_pkts_bulk = float(bwd_bulk["packets"]) / float(bwd_bulk["count"]) if bwd_bulk["count"] > 0 else 0.0
        bwd_avg_bulk_rate = float(bwd_bulk["bytes"]) / float(bwd_bulk["duration"]) if bwd_bulk["duration"] > 0 else 0.0

        payload = {
            "interface": flow.get("interface", "Wi-Fi"),
            "src_ip": flow["src_ip"],
            "dst_ip": flow["dst_ip"],
            "protocol": str(flow["protocol_num"]),
            "Source Port": flow["src_port"],
            "Destination Port": flow["dst_port"],
            "Protocol": flow["protocol_num"],
            "Flow Duration": flow_duration,
            "Total Fwd Packets": flow["fwd_packets"],
            "Total Backward Packets": flow["bwd_packets"],
            "Total Length of Fwd Packets": flow["fwd_bytes"],
            "Total Length of Bwd Packets": flow["bwd_bytes"],
            "Fwd Packet Length Max": fwd_max,
            "Fwd Packet Length Min": fwd_min,
            "Fwd Packet Length Mean": fwd_mean,
            "Fwd Packet Length Std": fwd_std,
            "Bwd Packet Length Max": bwd_max,
            "Bwd Packet Length Min": bwd_min,
            "Bwd Packet Length Mean": bwd_mean,
            "Bwd Packet Length Std": bwd_std,
            "Flow Bytes/s": _safe_rate(total_bytes, flow_duration_s),
            "Flow Packets/s": _safe_rate(total_packets, flow_duration_s),
            "Flow IAT Mean": flow_iat_mean,
            "Flow IAT Std": flow_iat_std,
            "Flow IAT Max": flow_iat_max,
            "Flow IAT Min": flow_iat_min,
            "Fwd IAT Total": float(sum(fwd_iats)) if fwd_iats else 0.0,
            "Fwd IAT Mean": fwd_iat_mean,
            "Fwd IAT Std": fwd_iat_std,
            "Fwd IAT Max": fwd_iat_max,
            "Fwd IAT Min": fwd_iat_min,
            "Bwd IAT Total": float(sum(bwd_iats)) if bwd_iats else 0.0,
            "Bwd IAT Mean": bwd_iat_mean,
            "Bwd IAT Std": bwd_iat_std,
            "Bwd IAT Max": bwd_iat_max,
            "Bwd IAT Min": bwd_iat_min,
            "Fwd PSH Flags": flow["fwd_psh_flags"],
            "Bwd PSH Flags": flow["bwd_psh_flags"],
            "Fwd URG Flags": flow["fwd_urg_flags"],
            "Bwd URG Flags": flow["bwd_urg_flags"],
            "Fwd Header Length": flow["fwd_header_length"],
            "Bwd Header Length": flow["bwd_header_length"],
            "Fwd Packets/s": _safe_rate(flow["fwd_packets"], flow_duration_s),
            "Bwd Packets/s": _safe_rate(flow["bwd_packets"], flow_duration_s),
            "Min Packet Length": pkt_min,
            "Max Packet Length": pkt_max,
            "Packet Length Mean": pkt_mean,
            "Packet Length Std": pkt_std,
            "Packet Length Variance": float(pkt_std * pkt_std),
            "FIN Flag Count": flow["flags"]["F"],
            "SYN Flag Count": flow["flags"]["S"],
            "RST Flag Count": flow["flags"]["R"],
            "PSH Flag Count": flow["flags"]["P"],
            "ACK Flag Count": flow["flags"]["A"],
            "URG Flag Count": flow["flags"]["U"],
            "CWE Flag Count": flow["flags"]["C"],
            "ECE Flag Count": flow["flags"]["E"],
            "Down/Up Ratio": down_up_ratio,
            "Average Packet Size": avg_pkt_size,
            "Avg Fwd Segment Size": fwd_mean,
            "Avg Bwd Segment Size": bwd_mean,
            "Fwd Avg Bytes/Bulk": fwd_avg_bytes_bulk,
            "Fwd Avg Packets/Bulk": fwd_avg_pkts_bulk,
            "Fwd Avg Bulk Rate": fwd_avg_bulk_rate,
            "Bwd Avg Bytes/Bulk": bwd_avg_bytes_bulk,
            "Bwd Avg Packets/Bulk": bwd_avg_pkts_bulk,
            "Bwd Avg Bulk Rate": bwd_avg_bulk_rate,
            "Subflow Fwd Packets": flow["fwd_packets"],
            "Subflow Fwd Bytes": flow["fwd_bytes"],
            "Subflow Bwd Packets": flow["bwd_packets"],
            "Subflow Bwd Bytes": flow["bwd_bytes"],
            "Init_Win_bytes_forward": flow["init_win_fwd"],
            "Init_Win_bytes_backward": flow["init_win_bwd"],
            "act_data_pkt_fwd": flow["act_data_pkt_fwd"],
            "min_seg_size_forward": int(flow["min_seg_size_fwd"] or 0),
            "Active Mean": active_mean,
            "Active Std": active_std,
            "Active Max": active_max,
            "Active Min": active_min,
            "Idle Mean": idle_mean,
            "Idle Std": idle_std,
            "Idle Max": idle_max,
            "Idle Min": idle_min,
            "packets": total_packets,
            "bytes": total_bytes,
            "flow_duration": flow_duration_s,
            "source_port": flow["src_port"],
            "destination_port": flow["dst_port"],
        }

        # Dataset includes duplicate Fwd Header Length column. Keep a mirrored value for compatibility.
        payload["Fwd Header Length Duplicate"] = payload["Fwd Header Length"]
        payload.update({
            'timestamp': flow['first_ts'], 'start_time': flow['first_ts'], 'end_time': flow['last_ts'],
            'window_id': flow['window_id'], 'window_start': self.window_origin + flow['window_id']*self.window_seconds,
            'window_end': self.window_origin + (flow['window_id']+1)*self.window_seconds,
            'window_seconds': self.window_seconds,
            'total_packets': total_packets, 'total_bytes': total_bytes,
            'forward_packets': flow['fwd_packets'], 'backward_packets': flow['bwd_packets'],
            'forward_bytes': flow['fwd_bytes'], 'backward_bytes': flow['bwd_bytes'],
            'tcp_syn': flow['flags']['S'], 'tcp_ack': flow['flags']['A'], 'tcp_fin': flow['flags']['F'],
        })
        unavailable = {}
        if flow['measurements_complete'] and flow['ports_available']:
            payload['unique_source_ports'] = len(flow['source_ports'])
        else:
            unavailable['unique_source_ports'] = 'Transport ports unavailable'
        if flow['measurements_complete'] and flow['ports_available'] and flow['tcp_available']:
            payload['ssh_connections'] = len(flow['ssh_syns'])
        else:
            unavailable['ssh_connections'] = 'TCP initiation metadata unavailable'
        if not flow['tcp_available']:
            for name in ('tcp_syn','tcp_ack','tcp_fin','SYN Flag Count','ACK Flag Count','FIN Flag Count'):
                payload.pop(name,None)
            unavailable.update({name: 'TCP flags unavailable' for name in ('tcp_syn','tcp_ack','tcp_fin')})
        if flow['icmp_available']:
            payload.update(icmp_requests=flow['icmp_requests'], icmp_replies=flow['icmp_replies'])
        else:
            unavailable.update({name: 'ICMP type not decoded' for name in ('icmp_requests', 'icmp_replies')})
        # A subsequently observed SSH banner can resolve earlier unknown TCP
        # bytes in this same connection/window, never a failed HTTP parse.
        ssh_applicable = flow['ssh_confirmed'] and not flow['http_events'] and flow['http_reasons'] <= {'non-HTTP or encrypted TCP application'}
        if (flow['http_available'] or ssh_applicable) and not any(flow['http_pending'].values()):
            events = flow['http_events']
            lengths = [length for method,length in events]
            payload.update(http_requests=len(events), http_get_requests=sum(method=='GET' for method,length in events),
                http_unique_methods=len({method for method,length in events}),
                avg_uri_length=sum(lengths)/len(lengths) if lengths else 0.0, max_uri_length=max(lengths) if lengths else 0)
        else:
            reason = '; '.join(sorted(flow['http_reasons'])) or 'Incomplete HTTP request headers at window end'
            unavailable.update({name: reason for name in HTTP_FIELDS})
        if flow_duration_s > 0:
            payload.update(packets_per_sec=total_packets/flow_duration_s, bytes_per_sec=total_bytes/flow_duration_s)
        else:
            for name in ('Flow Bytes/s', 'Flow Packets/s', 'Fwd Packets/s', 'Bwd Packets/s'):
                payload.pop(name, None)
            unavailable.update({name: 'Zero observed duration; rate is undefined' for name in ('packets_per_sec','bytes_per_sec')})
        if total_packets != len(flow['packet_lengths']) or total_bytes != sum(flow['packet_lengths']):
            raise ValueError('Directional packet/byte totals do not reconcile')
        payload['http_measurement_status'] = 'not_applicable_confirmed_ssh' if ssh_applicable else sorted(flow['http_statuses'])
        payload['unavailable_features'] = unavailable
        return payload

    def _collect_expired(self):
        now = time.time()
        expired = []
        for key, flow in list(self.active_flows.items()):
            end = self.window_origin + (flow['window_id']+1)*self.window_seconds
            if now >= end + .25:
                expired.append(self.active_flows.pop(key))
        return expired

    def _enqueue_windows(self, flows):
        windows = defaultdict(list)
        for flow in flows:
            windows[flow['window_id']].append(self._flow_to_payload(flow))
        self.pending_batches.extend(windows[index] for index in sorted(windows))

    def _send_pending(self):
        while self.pending_batches:
            payload = self.pending_batches[0]
            if not self.api_client.post_traffic_logs(payload):
                agent_logger.error('Traffic batch retained after rejected/failed upload')
                break
            self.pending_batches.pop(0)

    def _flush_and_send(self):
        self._enqueue_windows(self._collect_expired())
        self._send_pending()

    def _flush_all_and_send(self):
        self._enqueue_windows(list(self.active_flows.values()))
        self.active_flows.clear()
        self._send_pending()

    def start(self):
        if self.running: return
        self.running = True
        self.stop_event = threading.Event()
        agent_logger.info(f'Starting flow aggregator: five-second packet-time windows, poll={self.interval}s')
        def loop():
            while not self.stop_event.wait(self.interval):
                try:
                    with self.lock:
                        self.process_queue()
                        self._flush_and_send()
                except Exception as error:
                    agent_logger.error(f'Flow aggregation failed: {error}')
        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if hasattr(self,'stop_event'): self.stop_event.set()
        if self.thread: self.thread.join(timeout=20)
        with self.lock:
            self.process_queue()
            self._flush_all_and_send()
