"""Capture ordinary lab traffic and report host validation. No command polling."""
import argparse
from collections import deque
import json
from pathlib import Path
import sys
import time
from api_client.client import APIClient
from backend_setup import select_backend
from packet_capture.sniffer import PacketSniffer
from flow_processor.aggregator import FlowAggregator


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seconds', type=float, default=30)
    args = parser.parse_args()
    if args.seconds <= 0: parser.error('--seconds must be positive')
    api = APIClient()
    if sys.stdin.isatty(): select_backend(api)
    if not api.authenticate(): raise SystemExit('Backend authentication failed')
    packets = deque()
    sniffer = PacketSniffer(packets)
    aggregator = FlowAggregator(packets, api, interval=1)
    reports = []
    post = api.post_traffic_logs
    def recorded_post(flows):
        accepted = post(flows)
        reports.append({'accepted': accepted, 'flows': flows, 'result': getattr(api,'last_traffic_response',None)})
        return accepted
    api.post_traffic_logs = recorded_post
    sniffer.start()
    print('BENIGN VERIFICATION READY: generate ordinary ping/HTTP/DNS traffic now. No commands or isolation are polled.', flush=True)
    deadline = time.monotonic()+args.seconds
    try:
        while time.monotonic()<deadline:
            time.sleep(.2)
            if sniffer.stop_event.is_set(): raise RuntimeError('Packet capture failed; see agent log')
            aggregator.process_queue()
            aggregator._flush_and_send()
    except KeyboardInterrupt:
        print('Finishing benign verification')
    finally:
        sniffer.stop()
        aggregator.process_queue()
        aggregator._flush_all_and_send()
        destination=Path(__file__).resolve().parent/'benign_validation.json'
        destination.write_text(json.dumps({'backend_url': api.base_url, 'responses': reports, 'unsent_batches': len(aggregator.pending_batches)},indent=2))
        print(f'Verification report: {destination}; uploads={len(reports)}; unsent_batches={len(aggregator.pending_batches)}')
        if not reports: print('No flows captured. Live endpoint validation was not exercised.')

if __name__=='__main__': main()
