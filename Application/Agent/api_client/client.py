import requests
import json
import os
from pathlib import Path
from utils.logger import agent_logger

class APIClient:
    def __init__(self, config_path="config.json"):
        config_path = Path(__file__).resolve().parents[3] / "Custom/mininet-agent/config.json" if config_path == "config.json" else Path(config_path)
        self.config_path = config_path
        with open(config_path, "r") as f:
            self.config = json.load(f)
        self.base_url = os.environ.get("MININET_AGENT_BACKEND_URL", self.config.get("backend_url", "http://localhost:8000")).rstrip("/")
        self.api_key = os.environ.get("MININET_AGENT_API_KEY", self.config.get("api_key", ""))
        self.token = None
        self.default_timeout = 15

    def authenticate(self):
        try:
            url = f"{self.base_url}/api/agent/auth"
            res = requests.post(url, json={"api_key": self.api_key}, timeout=self.default_timeout)
            if res.status_code == 200:
                data = res.json()
                self.token = data.get("access_token")
                agent_logger.info("Backend authenticated")
                return True
            else:
                agent_logger.error(f"Authentication failed: {res.status_code} - {res.text}")
                return False
        except Exception as e:
            agent_logger.error(f"Connection error during auth: {e}")
            return False

    def _get_headers(self):
        if not self.token:
            return {}
        return {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json"
        }

    def clear_graph(self):
        """Wipe all nodes/edges in Neo4j before a fresh discovery scan."""
        if not self.token and not self.authenticate():
            return False

        try:
            url = f"{self.base_url}/api/network/clear"
            res = requests.post(url, headers=self._get_headers(), timeout=self.default_timeout)
            if res.status_code == 200:
                agent_logger.info("Graph database cleared for fresh scan.")
                return True
            else:
                agent_logger.error(f"Failed to clear graph: {res.text}")
                return False
        except Exception as e:
            agent_logger.error(f"Failed to clear graph: {e}")
            return False

    def post_devices(self, devices):
        if not self.token and not self.authenticate():
            return False
            
        try:
            url = f"{self.base_url}/api/network/devices"
            res = requests.post(url, json={"devices": devices}, headers=self._get_headers(), timeout=self.default_timeout)
            if res.status_code in [200, 201]:
                return True
            else:
                agent_logger.error(f"Failed to post devices: {res.text}")
                return False
        except Exception as e:
            agent_logger.error(f"Failed to post devices: {e}")
            return False

    def post_topology_flows(self, flows):
        if not self.token and not self.authenticate():
            return False
            
        try:
            url = f"{self.base_url}/api/network/flows"
            res = requests.post(url, json={"flows": flows}, headers=self._get_headers(), timeout=self.default_timeout)
            if res.status_code in [200, 201]:
                return True
            else:
                agent_logger.error(f"Failed to post flows: {res.text}")
                return False
        except Exception as e:
            agent_logger.error(f"Failed to post flows: {e}")
            return False

    def post_traffic_logs(self, flows):
        if not self.token and not self.authenticate():
            return False

        try:
            url = f"{self.base_url}/api/network/traffic-logs"
            res = requests.post(url, json={"flows": flows}, headers=self._get_headers(), timeout=10)
            if res.status_code in [200, 201]:
                return True
            else:
                agent_logger.error(f"Failed to post traffic logs: {res.text}")
                return False
        except Exception as e:
            agent_logger.error(f"Failed to post traffic logs: {e}")
            return False

    def post_flows(self, flows):
        # Backward compatibility alias.
        return self.post_topology_flows(flows)

    def fetch_commands(self):
        if not self.token and not self.authenticate():
            return []
            
        try:
            url = f"{self.base_url}/api/agent/commands"
            res = requests.get(url, headers=self._get_headers(), timeout=self.default_timeout)
            if res.status_code == 401 and self.authenticate():
                res = requests.get(url, headers=self._get_headers(), timeout=self.default_timeout)
            if res.status_code == 200:
                result = res.json()
                return result if isinstance(result, list) else result.get("commands", [])
            agent_logger.error(f"Command poll failed: HTTP {res.status_code}")
            return []
        except Exception as e:
            agent_logger.error(f"Failed to fetch commands: {e}")
            return []

    def complete_command(self, command_id, completed=True):
        if not self.token and not self.authenticate():
            return False
        try:
            response = requests.post(
                f"{self.base_url}/api/agent/commands/{command_id}/complete",
                json={"completed": completed},
                headers=self._get_headers(),
                timeout=self.default_timeout,
            )
            if response.status_code == 401 and self.authenticate():
                response = requests.post(
                    f"{self.base_url}/api/agent/commands/{command_id}/complete",
                    json={"completed": completed}, headers=self._get_headers(), timeout=self.default_timeout,
                )
            return response.status_code == 200
        except Exception as e:
            agent_logger.error(f"Failed to complete command {command_id}: {e}")
            return False
