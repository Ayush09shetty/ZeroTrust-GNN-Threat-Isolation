import ipaddress
import json
import os
import glob
from pathlib import Path
import threading
import time

from scapy.all import sniff, IP, TCP, UDP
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

        # A frame may be visible on both endpoint ports of an OVS switch.
        # Suppress a second observation of the same IP packet for a short
        # window while retaining repeated packets with a different IP ID/seq.
        ip_layer = packet[IP]
        transport = packet[TCP] if TCP in packet else (packet[UDP] if UDP in packet else None)
        duplicate_key = (
            str(src_ip), str(dst_ip), int(ip_layer.proto), int(ip_layer.id),
            int(ip_layer.len or len(packet)),
            int(transport.sport) if transport else 0,
            int(transport.dport) if transport else 0,
            int(transport.seq) if TCP in packet else 0,
            str(transport.flags) if TCP in packet else "",
        )
        now = time.monotonic()
        if now - self._recent_packets.get(duplicate_key, 0) < 0.25:
            return
        self._recent_packets[duplicate_key] = now
        if len(self._recent_packets) > 10000:
            cutoff = now - 1.0
            self._recent_packets = {key: seen for key, seen in self._recent_packets.items() if seen >= cutoff}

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
        self.raw_queue.append({
            "src_ip": str(src_ip), "dst_ip": str(dst_ip),
            "protocol": protocol_name, "protocol_number": int(packet[IP].proto),
            "src_port": src_port, "dst_port": dst_port, "bytes": packet_len,
            "timestamp": float(packet.time), "ip_header_len": ip_header_len,
            "tcp_header_len": tcp_header_len, "tcp_flags": tcp_flags,
            "tcp_window": tcp_window,
            "payload_len": max(packet_len - ip_header_len - tcp_header_len, 0),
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
