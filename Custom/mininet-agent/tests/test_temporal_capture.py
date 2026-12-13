import sys
import ipaddress
import unittest
from pathlib import Path
from collections import deque
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw
from packet_capture.sniffer import PacketSniffer
from packet_capture.measurements import HTTPMeasurements, HTTP_FIELDS
from flow_processor.aggregator import FlowAggregator

class TemporalCaptureTest(unittest.TestCase):
    def setUp(self):
        self.queue=deque()
        self.sniffer=PacketSniffer.__new__(PacketSniffer)
        self.sniffer.raw_queue=self.queue
        self.sniffer.networks=[ipaddress.ip_network('10.0.0.0/24')]
        self.sniffer.interface='s1-eth1,s1-eth2'
        self.sniffer._recent_packets={}
        self.sniffer.http=HTTPMeasurements()
        self.api=Mock();self.api.post_traffic_logs.return_value=True
        self.aggregator=FlowAggregator(self.queue,self.api)
    def packet(self,p,ts,iface='s1-eth1'):
        p=Ether(bytes(p));p.time=ts;p.sniffed_on=iface
        self.sniffer._packet_handler(p)
        return len(p)
    def tcp(self,src='10.0.0.1',dst='10.0.0.2',sport=50000,dport=80,flags='A',seq=101,payload=b''):
        return Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src=src,dst=dst)/TCP(sport=sport,dport=dport,flags=flags,seq=seq)/Raw(payload)
    def test_http_reassembly_units_rates_and_directional_totals(self):
        fwd=back=0
        fwd+=self.packet(self.tcp(flags='S',seq=100),100)
        back+=self.packet(self.tcp(src='10.0.0.2',dst='10.0.0.1',sport=80,dport=50000,flags='SA',seq=200),100.1)
        first=b'GET /ordinary HTTP/1.1\r\nHo';second=b'st: lab\r\n\r\n'
        fwd+=self.packet(self.tcp(payload=first),101)
        fwd+=self.packet(self.tcp(seq=101+len(first),payload=second),101.2)
        back+=self.packet(self.tcp(src='10.0.0.2',dst='10.0.0.1',sport=80,dport=50000,seq=201),102)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        self.assertEqual(row['Flow Duration'],2000000)
        self.assertEqual(row['flow_duration'],2.)
        self.assertEqual(row['packets_per_sec'],2.5)
        self.assertEqual(row['bytes_per_sec'],(fwd+back)/2)
        self.assertEqual((row['forward_packets'],row['backward_packets']),(3,2))
        self.assertEqual((row['forward_bytes'],row['backward_bytes']),(fwd,back))
        self.assertEqual(row['total_bytes'],fwd+back)
        self.assertEqual(row['tcp_syn'],2)
        self.assertEqual(row['tcp_ack'],4)
        self.assertEqual(row['http_requests'],1)
        self.assertEqual(row['http_get_requests'],1)
        self.assertEqual(row['http_unique_methods'],1)
        self.assertEqual(row['avg_uri_length'],len('/ordinary'))
        self.assertEqual(row['max_uri_length'],len('/ordinary'))
        self.assertEqual(row['unique_source_ports'],1)
    def test_mirrored_icmp_is_deduplicated_but_distinct_sequences_are_kept(self):
        p=Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src='10.0.0.1',dst='10.0.0.2')/ICMP(type=8,id=4,seq=1)
        self.packet(p,100,'s1-eth1');self.packet(p,100.001,'s1-eth2')
        self.packet(Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src='10.0.0.1',dst='10.0.0.2')/ICMP(type=8,id=4,seq=2),101)
        self.packet(Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src='10.0.0.2',dst='10.0.0.1')/ICMP(type=0,id=4,seq=1),102)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        self.assertEqual(row['total_packets'],3)
        self.assertEqual((row['icmp_requests'],row['icmp_replies']),(2,1))
    def test_five_second_boundaries_are_batched_separately_and_keep_direction(self):
        self.packet(self.tcp(flags='S',seq=100),100)
        self.packet(self.tcp(src='10.0.0.2',dst='10.0.0.1',sport=80,dport=50000,seq=300),105)
        self.packet(self.tcp(flags='A',seq=101),109.9)
        self.aggregator.process_queue()
        with patch('flow_processor.aggregator.time.time',return_value=111):self.aggregator._flush_and_send()
        self.assertEqual(self.api.post_traffic_logs.call_count,2)
        rows=[call.args[0][0] for call in self.api.post_traffic_logs.call_args_list]
        self.assertEqual([r['window_id'] for r in rows],[0,1])
        self.assertEqual((rows[1]['forward_packets'],rows[1]['backward_packets']),(1,1))
        self.assertEqual(rows[1]['src_ip'],'10.0.0.1')
        self.assertTrue(all(r['flow_duration']<=5 for r in rows))
    def test_unavailable_http_and_zero_duration_rates_are_not_fabricated(self):
        self.packet(self.tcp(dport=443,flags='PA',payload=b'\x16\x03\x03encrypted'),100)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        for field in HTTP_FIELDS+('packets_per_sec','bytes_per_sec'):
            self.assertNotIn(field,row);self.assertIn(field,row['unavailable_features'])
    def test_ssh_syn_retransmission_counts_one_connection_not_port_number(self):
        p=self.tcp(dport=22,flags='S',seq=100)
        self.packet(p,100);self.packet(p,101)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        self.assertEqual(row['ssh_connections'],1)
        self.assertEqual(row['unique_source_ports'],1)
        self.assertEqual(row['tcp_syn'],2)
    def test_retransmitted_http_bytes_do_not_duplicate_requests(self):
        self.packet(self.tcp(flags='S',seq=100),100)
        p=self.tcp(payload=b'GET / HTTP/1.1\r\nHost: lab\r\n\r\n')
        self.packet(p,101);self.packet(p,102)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        self.assertEqual(row['http_requests'],1);self.assertEqual(row['total_packets'],3)
    def test_measured_methods_uris_and_fin(self):
        self.packet(self.tcp(flags='S',seq=100),100)
        payload=b'GET / HTTP/1.1\r\nHost: lab\r\n\r\nPOST /form HTTP/1.1\r\nHost: lab\r\nContent-Length: 0\r\n\r\n'
        self.packet(self.tcp(payload=payload),101)
        self.packet(self.tcp(flags='FA',seq=101+len(payload)),102)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        self.assertEqual((row['http_requests'],row['http_get_requests'],row['http_unique_methods']),(2,1,2))
        self.assertEqual((row['avg_uri_length'],row['max_uri_length']),(3.,5))
        self.assertEqual(row['tcp_fin'],1)

    def test_midstream_and_partial_http_headers_are_explicitly_unavailable(self):
        self.packet(self.tcp(payload=b'GET / HTTP/1.1\r\nHost: lab\r\n\r\n'),100)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        self.assertNotIn('http_requests',row)
        self.assertIn('TCP stream started before capture',row['unavailable_features']['http_requests'])

    def test_no_payload_tcp_control_packets_have_observed_zero_http(self):
        self.packet(self.tcp(dport=22,flags='S',seq=100),100)
        self.packet(self.tcp(src='10.0.0.2',dst='10.0.0.1',sport=22,dport=50000,flags='RA',seq=0),101)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        for field in HTTP_FIELDS: self.assertEqual(row[field],0)
        self.assertNotIn('http_requests',row['unavailable_features'])

    def test_confirmed_ssh_banner_and_ciphertext_have_not_applicable_http(self):
        self.packet(self.tcp(dport=22,flags='S',seq=100),100)
        self.packet(self.tcp(src='10.0.0.2',dst='10.0.0.1',sport=22,dport=50000,seq=200,payload=b'SSH-2.0-OpenSSH_9.0\r\n'),101)
        self.packet(self.tcp(dport=22,seq=101,payload=b'opaque-ssh-record'),102)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        for field in HTTP_FIELDS:self.assertEqual(row[field],0)
        self.assertEqual(row['http_measurement_status'],'not_applicable_confirmed_ssh')
        self.assertEqual(row['ssh_connections'],1)

    def test_port_22_without_protocol_evidence_stays_unavailable(self):
        self.packet(self.tcp(dport=22,seq=100,payload=b'unknown-application'),100)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        self.assertNotIn('http_requests',row)
        self.assertIn('http_requests',row['unavailable_features'])

    def test_split_ssh_banner_resolves_initial_unknown_bytes(self):
        first=b'SSH-2.0-'
        self.packet(self.tcp(src='10.0.0.2',dst='10.0.0.1',sport=22,dport=50000,seq=200,payload=first),100)
        self.packet(self.tcp(src='10.0.0.2',dst='10.0.0.1',sport=22,dport=50000,seq=200+len(first),payload=b'OpenSSH_9.0\r\n'),101)
        self.aggregator.process_queue()
        row=self.aggregator._flow_to_payload(next(iter(self.aggregator.active_flows.values())))
        self.assertEqual(row['http_requests'],0)
        self.assertEqual(row['http_measurement_status'],'not_applicable_confirmed_ssh')

    def test_failed_batch_is_retained(self):
        self.api.post_traffic_logs.return_value=False
        self.packet(self.tcp(flags='S'),100);self.aggregator.process_queue()
        with patch('flow_processor.aggregator.time.time',return_value=106):self.aggregator._flush_and_send()
        self.assertEqual(len(self.aggregator.pending_batches),1)
if __name__=='__main__':unittest.main()
