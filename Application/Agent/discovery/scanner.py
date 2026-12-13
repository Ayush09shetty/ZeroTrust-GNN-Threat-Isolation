import nmap
import threading
import subprocess
import re
import socket
from utils.logger import agent_logger


class DeviceScanner:
    def __init__(self, api_client):
        self.api_client = api_client
        self._scan_stop_event = threading.Event()
        self._scan_thread = None
        try:
            self.nm = nmap.PortScanner()
        except Exception:
            agent_logger.error("Nmap not found. Device discovery will be limited or disabled.")
            self.nm = None

    # ── Helpers ────────────────────────────────────────────────────────────────

    def get_local_ip(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('10.255.255.255', 1))
            return s.getsockname()[0]
        except Exception:
            return '127.0.0.1'
        finally:
            s.close()

    def get_local_subnet(self):
        ip = self.get_local_ip()
        parts = ip.split('.')
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return "192.168.1.0/24"

    def get_default_gateway(self):
        """Return the default gateway IP by parsing 'route print' on Windows."""
        try:
            output = subprocess.check_output(
                ["route", "print", "0.0.0.0"],
                stderr=subprocess.DEVNULL,
                timeout=5
            ).decode(errors="ignore")
            # Look for: 0.0.0.0   0.0.0.0   <gateway>   <iface>
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    # Validate it looks like an IP
                    socket.inet_aton(gw)
                    return gw
        except Exception:
            pass
        # Fallback: assume .1 on the local subnet
        subnet = self.get_local_subnet()
        return subnet.replace(".0/24", ".1")

    # ── Core scan ──────────────────────────────────────────────────────────────

    def scan(self):
        if self.api_client.config.get("discovery_mode") == "mininet":
            from discovery.mininet import MininetScanner
            return MininetScanner(self.api_client).scan()
        if not self.nm:
            return []

        subnet = self.get_local_subnet()
        local_ip = self.get_local_ip()
        agent_logger.info(f"Starting discovery scan on {subnet}...")

        try:
            self.nm.scan(hosts=subnet, arguments='-sn')
            devices = []
            for host in self.nm.all_hosts():
                if self.nm[host].state() == 'up':
                    mac    = self.nm[host]['addresses'].get('mac', '')
                    vendor = ''
                    if mac and 'vendor' in self.nm[host] and mac in self.nm[host]['vendor']:
                        vendor = self.nm[host]['vendor'][mac]
                    hostname = self.nm[host].hostname()
                    if not hostname:
                        try:
                            hostname = socket.gethostbyaddr(host)[0]
                        except (socket.herror, socket.gaierror, OSError):
                            hostname = socket.gethostname() if host == local_ip else host
                    devices.append({
                        "ip":       host,
                        "mac":      mac,
                        "hostname": hostname,
                        "vendor":   vendor,
                    })

            if not devices:
                return []

            agent_logger.info(f"Device scan completed. Found {len(devices)} devices.")

            # ── Detect gateway and build topology edges ────────────────────
            gateway_ip = self.get_default_gateway()
            agent_logger.info(f"Default gateway detected: {gateway_ip}")

            # Ensure gateway is in the device list (it might not respond to ping)
            gateway_ips = {d["ip"] for d in devices}
            if gateway_ip not in gateway_ips:
                devices.append({
                    "ip":       gateway_ip,
                    "mac":      "",
                    "hostname": "Router",
                    "vendor":   "Router",
                })

            # Every device connects to the gateway — build edge list
            connections = []
            for device in devices:
                if device["ip"] == gateway_ip:
                    continue  # skip gateway→itself
                connections.append({
                    "src_ip":   device["ip"],
                    "dst_ip":   gateway_ip,
                    "protocol": "NETWORK",
                    "packets":  1,
                })

            # Also mark the agent machine connecting to gateway explicitly
            if local_ip not in {d["ip"] for d in devices}:
                connections.append({
                    "src_ip":   local_ip,
                    "dst_ip":   gateway_ip,
                    "protocol": "NETWORK",
                    "packets":  1,
                })

            # Push to backend
            self.api_client.clear_graph()
            self.api_client.post_devices(devices)

            if connections:
                agent_logger.info(f"Posting {len(connections)} topology edges to backend.")
                self.api_client.post_topology_flows(connections)

            return devices

        except Exception as e:
            agent_logger.error(f"Scan failed: {e}")
            return []

    def start_periodic_scan(self, interval=300):
        if self._scan_thread and self._scan_thread.is_alive():
            return

        self._scan_stop_event.clear()

        def loop():
            while not self._scan_stop_event.is_set():
                self.scan()
                self._scan_stop_event.wait(interval)

        self._scan_thread = threading.Thread(target=loop, daemon=True)
        self._scan_thread.start()

    def stop_periodic_scan(self):
        self._scan_stop_event.set()

