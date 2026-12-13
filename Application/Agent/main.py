import sys
import threading
import logging
from collections import deque
import customtkinter as ctk
from ui.dashboard import AgentDashboard
from api_client.client import APIClient
from packet_capture.sniffer import PacketSniffer
from flow_processor.aggregator import FlowAggregator
from command_handler.executor import CommandExecutor
from utils.logger import agent_logger

# Scan interval: every 2 minutes
SCAN_INTERVAL = 120
FLOW_AGGREGATION_INTERVAL = 20

class UILogHandler(logging.Handler):
    def __init__(self, dashboard):
        super().__init__()
        self.dashboard = dashboard
        
    def emit(self, record):
        msg = self.format(record)
        try:
            self.dashboard.append_log(msg)
        except Exception:
            pass

class AgentCore:
    def __init__(self):
        self.api     = APIClient()
        if self.api.config.get("discovery_mode") == "mininet":
            from discovery.mininet import MininetScanner
            self.scanner = MininetScanner(self.api)
        else:
            from discovery.scanner import DeviceScanner
            self.scanner = DeviceScanner(self.api)
        self.raw_queue = deque()
        self.sniffer = PacketSniffer(self.raw_queue)
        self.aggregator = FlowAggregator(self.raw_queue, self.api, interval=FLOW_AGGREGATION_INTERVAL)
        self.executor = CommandExecutor(self.api, topology_scanner=self.scanner if self.api.config.get("discovery_mode") == "mininet" else None)
        self.running = False

    def start_all(self, skip_auth=False):
        if self.running:
            return
        agent_logger.info("Agent startup sequence initiated...")
        if skip_auth or self.api.authenticate():
            self.sniffer.start()
            self.aggregator.start()
            self.executor.start()
            self.scanner.start_periodic_scan(SCAN_INTERVAL)
            self.running = True
            agent_logger.info(
                f"Agent started. Monitoring active, flow interval {FLOW_AGGREGATION_INTERVAL}s, discovery every {SCAN_INTERVAL}s."
            )
        else:
            agent_logger.error("Startup aborted. Backend authentication failed.")

    def stop_all(self):
        if not self.running:
            return
        agent_logger.info("Agent stopping...")
        self.sniffer.stop()
        self.aggregator.stop()
        self.executor.stop()
        self.scanner.stop_periodic_scan()
        self.running = False
        agent_logger.info("Agent stopped.")

    def trigger_scan(self):
        agent_logger.info("Manual scan triggered...")
        threading.Thread(target=self.scanner.scan, daemon=True).start()

    def reconnect(self):
        agent_logger.info("Attempting backend reconnect...")
        threading.Thread(target=self.api.authenticate, daemon=True).start()

def main():
    core = AgentCore()
    dashboard = AgentDashboard(core)
    
    # Hook logger to UI
    ui_handler = UILogHandler(dashboard)
    ui_handler.setFormatter(logging.Formatter('[%(asctime)s] %(message)s', datefmt='%H:%M:%S'))
    agent_logger.logger.addHandler(ui_handler)
    
    agent_logger.info("Agent UI loaded.")
    dashboard.mainloop()

if __name__ == "__main__":
    main()

