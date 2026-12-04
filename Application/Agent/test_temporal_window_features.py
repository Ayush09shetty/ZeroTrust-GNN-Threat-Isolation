import unittest
from collections import deque

from scapy.all import ICMP, IP, Raw, TCP

from flow_processor.aggregator import FlowAggregator
from packet_capture.sniffer import PacketSniffer, parse_http_request


class RecordingAPI:
    def __init__(self):
        self.windows = []

    def post_traffic_logs(self, flows):
        self.windows.append(flows)
        return True


def packet(src_port, dst_port, timestamp, flags="", **features):
    return {
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol_number": 6,
        "bytes": 100,
        "timestamp": timestamp,
        "tcp_flags": flags,
        "icmp_type": None,
        "http_method": "",
        "http_uri_length": 0,
        **features,
    }


class TemporalWindowFeatureTests(unittest.TestCase):
    def test_window_contains_ssh_ports_and_http_features(self):
        api = RecordingAPI()
        packets = deque(
            [
                packet(51000, 22, 100.0, "S"),
                packet(51000, 22, 100.1, "A"),
                packet(51001, 443, 100.2, http_method="GET", http_uri_length=12),
            ]
        )
        aggregator = FlowAggregator(packets, api, interval=5)
        aggregator.process_queue()
        aggregator._flush_all_and_send(100.0, 105.0)

        self.assertEqual(len(api.windows), 1)
        flows = api.windows[0]
        self.assertEqual({flow["unique_source_ports"] for flow in flows}, {2})
        self.assertEqual({flow["ssh_connections"] for flow in flows}, {1})
        self.assertEqual({flow["window_start"] for flow in flows}, {100.0})
        self.assertEqual({flow["window_end"] for flow in flows}, {105.0})
        ssh = next(flow for flow in flows if flow["destination_port"] == 22)
        self.assertAlmostEqual(ssh["flow_duration"], 0.1)
        self.assertAlmostEqual(ssh["Flow Duration"], 100000, delta=1)
        https = next(flow for flow in flows if flow["destination_port"] == 443)
        self.assertEqual(https["http_requests"], 1)
        self.assertEqual(https["http_get_requests"], 1)
        self.assertEqual(https["http_unique_methods"], 1)
        self.assertEqual(https["avg_uri_length"], 12.0)

    def test_icmp_echo_request_and_reply_are_counted(self):
        api = RecordingAPI()
        packets = deque(
            [
                {
                    **packet(0, 0, 100.0),
                    "protocol_number": 1,
                    "icmp_type": 8,
                },
                {
                    **packet(0, 0, 100.1),
                    "protocol_number": 1,
                    "icmp_type": 0,
                },
            ]
        )
        aggregator = FlowAggregator(packets, api, interval=5)
        aggregator.process_queue()
        aggregator._flush_all_and_send(100.0, 105.0)

        flow = api.windows[0][0]
        self.assertEqual(flow["icmp_requests"], 1)
        self.assertEqual(flow["icmp_replies"], 1)

    def test_http_request_parser_only_counts_complete_visible_request_lines(self):
        self.assertEqual(parse_http_request(b"GET /index HTTP/1.1\r\nHost: test\r\n"), ("GET", 6))
        self.assertEqual(parse_http_request(b"not an HTTP request"), ("", 0))

    def test_packet_sniffer_emits_http_and_icmp_features(self):
        captured = deque()
        sniffer = PacketSniffer(captured)
        sniffer._packet_handler(
            IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=51000, dport=80)
            / Raw(load=b"GET /index HTTP/1.1\r\nHost: example\r\n")
        )
        http_packet = captured.pop()
        self.assertEqual(http_packet["http_method"], "GET")
        self.assertEqual(http_packet["http_uri_length"], 6)

        sniffer._packet_handler(
            IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8)
        )
        icmp_packet = captured.pop()
        self.assertEqual(icmp_packet["protocol_number"], 1)
        self.assertEqual(icmp_packet["icmp_type"], 8)


if __name__ == "__main__":
    unittest.main()