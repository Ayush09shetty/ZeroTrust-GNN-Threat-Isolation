import threading
import time
import subprocess
from utils.logger import agent_logger

class CommandExecutor:
    def __init__(self, api_client, poll_interval=10, topology_scanner=None):
        self.api_client = api_client
        self.topology_scanner = topology_scanner
        self.poll_interval = poll_interval
        self.running = False

    def isolate_device(self, ip):
        if self.api_client.config.get("discovery_mode") == "mininet":
            raise RuntimeError("Mininet isolation requires a queued command through the live executor")
        agent_logger.info(f"Isolating device: {ip}")
        cmd = f'netsh advfirewall firewall add rule name="BlockDevice_{ip}" dir=in action=block remoteip={ip}'
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
            if result.returncode == 0:
                agent_logger.info(f"Successfully isolated {ip}")
            else:
                agent_logger.error(f"Failed to isolate {ip}: {result.stderr}")
            return result.returncode == 0
        except Exception as e:
            agent_logger.error(f"Exception isolating device {ip}: {e}")
            return False

    def release_device(self, ip):
        if self.api_client.config.get("discovery_mode") == "mininet":
            raise RuntimeError("Mininet release requires a queued command through the live executor")
        agent_logger.info(f"Releasing device: {ip}")
        cmd = f'netsh advfirewall firewall delete rule name="BlockDevice_{ip}" dir=in'
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
            if result.returncode == 0:
                agent_logger.info(f"Successfully released {ip}")
                return True
            details = (result.stderr or result.stdout).strip()
            if "No rules match" in details or "No rules were found" in details:
                agent_logger.info(f"Device {ip} was already released")
                return True
            agent_logger.error(f"Failed to release {ip}: {details or 'netsh returned a failure'}")
        except Exception as e:
            agent_logger.error(f"Exception releasing {ip}: {e}")
        return False

    def poll_commands(self):
        commands = self.api_client.fetch_commands()
        for cmd in commands:
            if self.topology_scanner and self.topology_scanner.process_command(cmd):
                continue
            action = cmd.get("action")
            target_ip = cmd.get("ip")
            if not target_ip:
                continue
            if action not in {"isolate", "release"}:
                continue
            completed = self.isolate_device(target_ip) if action == "isolate" else self.release_device(target_ip)
            self.api_client.complete_command(cmd.get("id"), completed)

    def start(self):
        self.running = True
        agent_logger.info("Starting command polling loop")
        def loop():
            while self.running:
                self.poll_commands()
                time.sleep(self.poll_interval)
                
        threading.Thread(target=loop, daemon=True).start()

    def stop(self):
        self.running = False
