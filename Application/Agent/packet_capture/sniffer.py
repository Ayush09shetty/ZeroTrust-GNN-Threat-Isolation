from scapy.all import sniff, conf, IP, TCP, UDP, ICMP, Raw
import threading
from utils.logger import agent_logger


HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"}


def parse_http_request(payload):
    first_line = payload.split(b"\r\n", 1)[0]
    parts = first_line.split()
    if len(parts) < 3 or parts[0].decode("ascii", errors="ignore").upper() not in HTTP_METHODS:
        return "", 0
    if not parts[2].startswith(b"HTTP/"):
        return "", 0
    return parts[0].decode("ascii").upper(), len(parts[1])


class PacketSniffer:
    def __init__(self, raw_queue):
        self.raw_queue = raw_queue
        self.stop_event = threading.Event()
        self.thread = None
        try:
            self.interface = getattr(conf.iface, "name", None) or getattr(conf.iface, "description", None) or "Wi-Fi"
        except Exception:
            self.interface = "Wi-Fi"

    def _packet_handler(self, packet):
        if IP in packet:
            protocol_name = "TCP" if TCP in packet else ("UDP" if UDP in packet else ("ICMP" if ICMP in packet else "OTHER"))
            protocol_number = int(packet[IP].proto)

            src_port = 0
            dst_port = 0
            tcp_flags = ""
            tcp_window = 0
            tcp_header_len = 0
            icmp_type = int(packet[ICMP].type) if ICMP in packet else None
            http_method = ""
            http_uri_length = 0

            if TCP in packet:
                src_port = int(packet[TCP].sport)
                dst_port = int(packet[TCP].dport)
                tcp_flags = str(packet[TCP].flags)
                tcp_window = int(getattr(packet[TCP], "window", 0) or 0)
                tcp_header_len = int(getattr(packet[TCP], "dataofs", 0) or 0) * 4
                if Raw in packet:
                    http_method, http_uri_length = parse_http_request(bytes(packet[Raw].load))
            elif UDP in packet:
                src_port = int(packet[UDP].sport)
                dst_port = int(packet[UDP].dport)

            ip_header_len = int(getattr(packet[IP], "ihl", 0) or 0) * 4
            packet_len = int(len(packet))
            payload_len = max(packet_len - ip_header_len - tcp_header_len, 0)

            self.raw_queue.append({
                "src_ip": packet[IP].src,
                "dst_ip": packet[IP].dst,
                "protocol": protocol_name,
                "protocol_number": protocol_number,
                "icmp_type": icmp_type,
                "http_method": http_method,
                "http_uri_length": http_uri_length,
                "src_port": src_port,
                "dst_port": dst_port,
                "bytes": packet_len,
                "timestamp": float(packet.time),
                "ip_header_len": ip_header_len,
                "tcp_header_len": tcp_header_len,
                "tcp_flags": tcp_flags,
                "tcp_window": tcp_window,
                "payload_len": payload_len,
                "interface": self.interface,
            })

    def start(self):
        agent_logger.info(f"Starting packet sniffer on interface: {self.interface}...")
        def sniffer_loop():
            # In a real environment, you might want to specify interface or filter
            sniff(prn=self._packet_handler, store=False, stop_filter=lambda x: self.stop_event.is_set())
            
        self.thread = threading.Thread(target=sniffer_loop, daemon=True)
        self.thread.start()

    def stop(self):
        agent_logger.info("Stopping packet sniffer...")
        self.stop_event.set()
        if self.thread:
            # We don't join aggressively because scapy sniff can block
            pass
