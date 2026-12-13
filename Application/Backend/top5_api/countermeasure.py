from __future__ import annotations

from typing import Dict, List


CONFIDENCE_THRESHOLD = 0.65
CLASS_NAMES = ["BENIGN", "DDoS", "DoS Hulk", "PortScan"]

COUNTERMEASURE_MAP: Dict[str, List[str]] = {
    "BENIGN": ["ALLOW: no action required"],
    "NaN": [
        "QUARANTINE: isolate flow for manual inspection",
        "LOG: unknown traffic pattern - escalate to analyst",
    ],
    "DoS Hulk": [
        "BLOCK: rate-limit source IP (iptables -I INPUT -s <SRC_IP> -m limit --limit 20/min -j ACCEPT)",
        "BLOCK: drop excess HTTP floods (iptables -A INPUT -s <SRC_IP> -p tcp --dport 80 -j DROP)",
        "ALERT: notify SOC - DoS Hulk flood detected from <SRC_IP>",
        "MITIGATE: enable HTTP rate-limit on web server (nginx: limit_req_zone)",
    ],
    "PortScan": [
        "BLOCK: drop source IP for 10 min (iptables -A INPUT -s <SRC_IP> -j DROP)",
        "LOG: record port scan attempt - source <SRC_IP> -> destination <DST_IP>",
        "ALERT: notify firewall - possible reconnaissance activity",
        "HARDEN: close unused ports (ufw deny <SCANNED_PORT>/tcp)",
    ],
    "DDoS": [
        "BLOCK: null-route attacker subnet (ip route add blackhole <SRC_SUBNET>/24)",
        "SCRUB: redirect traffic to DDoS scrubbing service",
        "ALERT: CRITICAL - DDoS in progress, notify NOC + upstream ISP",
        "MITIGATE: enable SYN cookies (sysctl -w net.ipv4.tcp_syncookies=1)",
        "SCALE: trigger auto-scaling for affected services",
    ],
}


class CountermeasureEngine:
    def __init__(self, countermeasure_map: Dict[str, List[str]] = COUNTERMEASURE_MAP):
        self.map = countermeasure_map

    def get_actions(self, label: str, src_ip: str, dst_ip: str) -> List[str]:
        actions = self.map.get(label, ["UNKNOWN: no countermeasure defined for this class"])
        resolved: List[str] = []
        for action in actions:
            action = action.replace("<SRC_IP>", src_ip).replace("<DST_IP>", dst_ip)
            if "." in src_ip:
                src_subnet = ".".join(src_ip.split(".")[:3]) + ".0"
            else:
                src_subnet = src_ip
            resolved.append(action.replace("<SRC_SUBNET>", src_subnet))
        return resolved

    def respond(self, label: str, src_ip: str, dst_ip: str) -> None:
        for action in self.get_actions(label, src_ip, dst_ip):
            print(action)
