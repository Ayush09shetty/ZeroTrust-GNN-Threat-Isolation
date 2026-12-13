import ipaddress
import json
import os
import glob
from pathlib import Path
import threading
import time

from scapy.all import sniff, IP, TCP, UDP, ICMP
from packet_capture.measurements import HTTPMeasurements
from utils.logger import agent_logger


class PacketSniffer:
    def __init__(self, raw_queue, config_path="config.json"):
        config_path = Path(__file__).resolve().parents[1] / "config.json" if config_path == "config.json" else Path(config_path)
        with open(config_path, "r", encoding="utf-8") as config_file:
            config = json.load(config_file)
        self.raw_queue = raw_queue
        self.stop_event = threading.Event()
        self.thread = None
        configured_cidrs = os.environ.get("MININET_AGENT_CIDR", "")
        if configured_cidrs:
            cidr_values = [value.strip() for value in configured_cidrs.split(",") if value.strip()]
        else:
            cidr_values = config.get("capture_cidrs") or [config.get("capture_cidr", "10.0.0.0/24")]
        self.networks = [ipaddress.ip_network(value, strict=False) for value in cidr_values]
        configured_interfaces = os.environ.get("MININET_AGENT_INTERFACES", "")
        interface_patterns = [item.strip() for item in configured_interfaces.split(",") if item.strip()]
        if not interface_patterns:
            interface_patterns = config.get("interfaces", [])
        self.interfaces = sorted({
            path.rsplit("/", 1)[-1]
            for pattern in interface_patterns
            for path in glob.glob(f"/sys/class/net/{pattern}")
        })
        if not self.interfaces:
            raise ValueError("No configured Mininet interfaces were found. Start Mininet first and check MININET_AGENT_INTERFACES/config.json.")
        self.interface = ",".join(self.interfaces)
        self._recent_packets = {}
        self.http = HTTPMeasurements()

    def _packet_handler(self, packet):
        if IP not in packet:
            return
        try:
            src_ip = ipaddress.ip_address(packet[IP].src)
            dst_ip = ipaddress.ip_address(packet[IP].dst)
        except ValueError:
            return
        # Require both endpoints to be inside the Mininet subnet. This keeps
        # host-to-backend and other VM traffic out of the telemetry stream.
        if not (
            any(src_ip in network for network in self.networks)
            and any(dst_ip in network for network in self.networks)
        ):
            return

        # Suppress mirrored/routed observations across interfaces only. Include
        # full IP payload (ICMP sequence/TCP ACK/data), unlike the old tuple key.
        canonical = packet[IP].copy()
        canonical.ttl = 0
        canonical.chksum = 0
        fingerprint = bytes(canonical)
        interface = str(getattr(packet, 'sniffed_on', self.interface))
        now = time.monotonic()
        previous = self._recent_packets.get(fingerprint)
        if previous and now-previous[0] < .05 and interface not in previous[1]:
            previous[1].add(interface)
            return
        self._recent_packets[fingerprint] = (now, {interface})
        if len(self._recent_packets) > 10000:
            self._recent_packets = {key: seen for key, seen in self._recent_packets.items() if now-seen[0] < .05}

        protocol_name = "TCP" if TCP in packet else ("UDP" if UDP in packet else ("ICMP" if int(packet[IP].proto) == 1 else "OTHER"))
        src_port = dst_port = tcp_window = tcp_header_len = 0
        tcp_flags = ""
        if TCP in packet:
            src_port, dst_port = int(packet[TCP].sport), int(packet[TCP].dport)
            tcp_flags = str(packet[TCP].flags)
            tcp_window = int(getattr(packet[TCP], "window", 0) or 0)
            tcp_header_len = int(getattr(packet[TCP], "dataofs", 0) or 0) * 4
        elif UDP in packet:
            src_port, dst_port = int(packet[UDP].sport), int(packet[UDP].dport)

        ip_header_len = int(getattr(packet[IP], "ihl", 0) or 0) * 4
        packet_len = int(len(packet))
        http_events, http_available, http_reason = [], True, 'not_applicable_non_tcp'
        if TCP in packet:
            key = (str(src_ip), src_port, str(dst_ip), dst_port)
            http_events, http_available, http_reason = self.http.observe(key, int(packet[TCP].seq), tcp_flags, bytes(packet[TCP].payload))
        if int(packet[IP].proto) == 6 and TCP not in packet:
            http_available, http_reason = False, 'TCP header unavailable (fragmented or truncated packet)'
        http_pending = False
        if TCP in packet and key in self.http.streams:
            state = self.http.streams[key]
            http_pending = bool(state['buffer']) and not state['body']
        transport_header = tcp_header_len if TCP in packet else (8 if UDP in packet else 0)
        payload_len = max(len(bytes(packet[IP])) - ip_header_len - transport_header, 0)
        self.raw_queue.append({
            "src_ip": str(src_ip), "dst_ip": str(dst_ip),
            "protocol": protocol_name, "protocol_number": int(packet[IP].proto),
            "src_port": src_port, "dst_port": dst_port, "bytes": packet_len,
            "timestamp": float(packet.time), "ip_header_len": ip_header_len,
            "tcp_header_len": tcp_header_len, "tcp_flags": tcp_flags,
            "tcp_window": tcp_window,
            "payload_len": payload_len,
            "tcp_seq": int(packet[TCP].seq) if TCP in packet else None,
            "tcp_available": int(packet[IP].proto) != 6 or TCP in packet,
            "ports_available": int(packet[IP].proto) not in (6,17) or TCP in packet or UDP in packet,
            "icmp_type": int(packet[ICMP].type) if ICMP in packet else None,
            "icmp_available": int(packet[IP].proto) != 1 or ICMP in packet,
            "http_events": http_events, "http_available": http_available, "http_pending": http_pending,
            "http_unavailable_reason": http_reason,
            "http_measurement_status": http_reason if http_available and http_reason else ("measured_http1" if http_available else "unavailable"),
            "interface": self.interface,
        })

    def start(self):
        bpf_networks = " or ".join(f"net {network}" for network in self.networks)
        bpf_filter = f"ip and ({bpf_networks})"
        agent_logger.info(f"Capturing Mininet CIDRs {', '.join(map(str, self.networks))} on: {self.interface}")

        def sniffer_loop():
            try:
                # The callback applies the CIDR check too; the BPF filter is an
                # early optimization and Scapy supports interface lists on Linux.
                sniff(iface=self.interfaces, filter=bpf_filter, prn=self._packet_handler,
                      store=False, stop_filter=lambda _packet: self.stop_event.is_set())
            except Exception as error:
                agent_logger.error(f"Packet capture failed: {error}")
                self.stop_event.set()

        self.thread = threading.Thread(target=sniffer_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2)
