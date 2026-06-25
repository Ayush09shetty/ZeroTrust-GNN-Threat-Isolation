import threading
import time
import subprocess
from utils.logger import agent_logger

class CommandExecutor:
    def __init__(self, api_client, poll_interval=10):
        self.api_client = api_client
        self.poll_interval = poll_interval
        self.running = False

    def isolate_device(self, ip):
        agent_logger.info(f"Isolating device: {ip}")
        # Windows firewall command
        cmd = f'netsh advfirewall firewall add rule name="BlockDevice_{ip}" dir=in action=block remoteip={ip}'
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
            if result.returncode == 0:
                agent_logger.info(f"Successfully isolated {ip}")
            else:
                agent_logger.error(f"Failed to isolate {ip}: {result.stderr}")
        except Exception as e:
            agent_logger.error(f"Exception isolating device {ip}: {e}")

    def poll_commands(self):
        commands = self.api_client.fetch_commands()
        for cmd in commands:
            action = cmd.get("action")
            target_ip = cmd.get("ip")
            if action == "isolate" and target_ip:
                self.isolate_device(target_ip)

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
