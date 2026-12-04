import statistics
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
        self.interval = interval
        self.active_flows = {}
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
            "icmp_requests": 0,
            "icmp_replies": 0,
            "http_requests": 0,
            "http_get_requests": 0,
            "http_methods": set(),
            "http_uri_lengths": [],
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
        while self.raw_queue:
            pkt = self.raw_queue.popleft()

            forward_key = self._flow_key(pkt)
            reverse_key = (
                pkt["dst_ip"],
                int(pkt.get("dst_port", 0)),
                pkt["src_ip"],
                int(pkt.get("src_port", 0)),
                int(pkt.get("protocol_number", 0)),
            )

            direction = "fwd"
            key = forward_key
            if reverse_key in self.active_flows:
                direction = "bwd"
                key = reverse_key
            elif forward_key not in self.active_flows:
                self.active_flows[forward_key] = self._new_flow_state(pkt)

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
            flow["last_ts"] = max(flow["last_ts"], pkt_ts)
            flow["packet_times"].append(pkt_ts)
            flow["packet_lengths"].append(pkt_bytes)

            flags = str(pkt.get("tcp_flags", ""))
            for flag in flow["flags"]:
                if flag in flags:
                    flow["flags"][flag] += 1

            icmp_type = pkt.get("icmp_type")
            if str(icmp_type) == "8":
                flow["icmp_requests"] += 1
            elif str(icmp_type) == "0":
                flow["icmp_replies"] += 1

            http_method = str(pkt.get("http_method", "")).upper()
            if http_method:
                flow["http_requests"] += 1
                flow["http_methods"].add(http_method)
                if http_method == "GET":
                    flow["http_get_requests"] += 1
                uri_length = int(pkt.get("http_uri_length", 0) or 0)
                if uri_length > 0:
                    flow["http_uri_lengths"].append(uri_length)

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
        flow_duration = int(flow_duration_s * 1_000_000)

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

        active_mean, active_std, active_max, active_min = _safe_stats(flow["active_periods"])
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
            "timestamp": flow["first_ts"],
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
            "packets_per_sec": _safe_rate(total_packets, flow_duration_s),
            "bytes_per_sec": _safe_rate(total_bytes, flow_duration_s),
            "total_packets": total_packets,
            "total_bytes": total_bytes,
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
            "tcp_syn": flow["flags"]["S"],
            "tcp_ack": flow["flags"]["A"],
            "tcp_fin": flow["flags"]["F"],
            "icmp_requests": flow["icmp_requests"],
            "icmp_replies": flow["icmp_replies"],
            "http_requests": flow["http_requests"],
            "http_get_requests": flow["http_get_requests"],
            "http_unique_methods": len(flow["http_methods"]),
            "avg_uri_length": (
                float(statistics.mean(flow["http_uri_lengths"]))
                if flow["http_uri_lengths"] else 0.0
            ),
            "max_uri_length": max(flow["http_uri_lengths"], default=0),
        }

        # Dataset includes duplicate Fwd Header Length column. Keep a mirrored value for compatibility.
        payload["Fwd Header Length Duplicate"] = payload["Fwd Header Length"]
        return payload

    def _flush_all_and_send(self, window_start=None, window_end=None):
        if not self.active_flows:
            return
        payload = [self._flow_to_payload(flow) for flow in self.active_flows.values()]
        self.active_flows.clear()

        source_ports = {}
        ssh_connections = {}
        for flow in payload:
            source_ip = flow["src_ip"]
            source_ports.setdefault(source_ip, set()).add(int(flow["source_port"]))
            if int(flow["destination_port"]) == 22:
                ssh_connections[source_ip] = ssh_connections.get(source_ip, 0) + int(flow["tcp_syn"])

        for flow in payload:
            source_ip = flow["src_ip"]
            flow["unique_source_ports"] = len(source_ports[source_ip])
            flow["ssh_connections"] = ssh_connections.get(source_ip, 0)
            if window_start is not None:
                flow["window_start"] = window_start
            if window_end is not None:
                flow["window_end"] = window_end

        if payload:
            if self.api_client.post_traffic_logs(payload):
                agent_logger.info(f"{len(payload)} temporal window flows accepted by backend")

    def start(self):
        if self.running:
            return
        self.running = True
        agent_logger.info(f"Starting flow aggregator (interval={self.interval}s)")

        def loop():
            window_start = time.time()
            while self.running:
                time.sleep(self.interval)
                self.process_queue()
                window_end = time.time()
                self._flush_all_and_send(window_start, window_end)
                window_start = window_end

        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        self.process_queue()
        self._flush_all_and_send()
