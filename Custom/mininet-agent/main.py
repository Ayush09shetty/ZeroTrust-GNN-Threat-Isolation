"""Capture Mininet-only traffic and forward aggregated flows to Django."""

import sys
import signal
import threading
from collections import deque

from api_client.client import APIClient
from backend_setup import select_backend
from flow_processor.aggregator import FlowAggregator
from packet_capture.sniffer import PacketSniffer
from utils.logger import agent_logger
from discovery.mininet import MininetScanner


def main():
    api = APIClient()
    interactive = sys.stdin.isatty()
    try:
        if interactive:
            select_backend(api)
        while not api.authenticate():
            if not interactive:
                raise SystemExit("Backend authentication failed; check MININET_AGENT_BACKEND_URL and MININET_AGENT_API_KEY.")
            print("Connection/authentication failed. Check the host backend and existing API key. Retry with another address, or press Ctrl+C to exit.")
            select_backend(api)
    except (KeyboardInterrupt, EOFError):
        raise SystemExit("Agent startup cancelled.") from None
    scanner = MininetScanner(api)
    packets = deque()
    try:
        sniffer = PacketSniffer(packets)
    except ValueError as error:
        raise SystemExit(
            f"{error}\n"
            "Keep the Mininet topology running in another terminal, then retry this agent.\n"
            "Inspect available interfaces with: ip -br link"
        ) from None
    aggregator = FlowAggregator(packets, api, interval=api.config.get("log_interval", 20))
    stopped = threading.Event()

    def stop_agent(*_):
        if stopped.is_set():
            return
        stopped.set()
        scanner.stop_periodic_scan()
        sniffer.stop()
        aggregator.stop()

    signal.signal(signal.SIGINT, stop_agent)
    signal.signal(signal.SIGTERM, stop_agent)

    agent_logger.info("Starting Mininet-only traffic capture; ordinary subnet discovery is disabled; authenticated topology refresh polling is enabled.")
    sniffer.start()
    aggregator.start()
    scanner.start_periodic_scan(15, poll_commands=True)
    try:
        stopped.wait()
    finally:
        stop_agent()


if __name__ == "__main__":
    main()
