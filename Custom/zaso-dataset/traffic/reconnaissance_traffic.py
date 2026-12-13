#!/usr/bin/env python3

import random
import subprocess
import sys
import time
from pathlib import Path


ATTACKER = "10.10.50.10"

TARGETS = {
    "web": "10.10.20.10",
    "db": "10.10.20.20",
    "dns": "10.10.20.30",
    "fileserver": "10.10.20.40",
    "sshserver": "10.10.20.50",
    "publicweb": "10.10.30.10",
    "api": "10.10.30.20",
}

PORTS = {
    "web": 80,
    "dns": 53,
    "ssh": 22,
    "file": 8000,
    "api": 8080,
}


PROFILES = {
    2: {
        "name": "internal_slow",
        "targets": ["web", "db", "dns", "sshserver"],
        "ports": [22, 53, 80],
        "service_detection": False,
        "delay": (1.5, 3.0),
    },

    3: {
        "name": "dmz_slow",
        "targets": ["publicweb", "api"],
        "ports": [80, 8080],
        "service_detection": False,
        "delay": (2.0, 4.0),
    },

    4: {
        "name": "mixed_targeted",
        "targets": ["web", "publicweb", "api", "sshserver"],
        "ports": [22, 80, 8080],
        "service_detection": False,
        "delay": (1.0, 2.5),
    },

    5: {
        "name": "service_discovery",
        "targets": ["web", "fileserver", "publicweb", "api"],
        "ports": [22, 53, 80, 8000, 8080],
        "service_detection": True,
        "delay": (2.0, 4.0),
    },

    6: {
        "name": "targeted_services",
        "targets": ["dns", "fileserver", "sshserver"],
        "ports": [22, 53, 8000],
        "service_detection": False,
        "delay": (1.5, 3.5),
    },

    7: {
        "name": "mixed_slow_scan",
        "targets": list(TARGETS.keys()),
        "ports": [22, 53, 80, 8000, 8080],
        "service_detection": False,
        "delay": (2.5, 5.0),
    },
}


def run_nmap(target, ports, service_detection=False):

    command = [
        "nmap",
        "-sS",
        "-Pn",
        "-n",
        "-T3",
        "-p",
        ",".join(str(p) for p in ports),
    ]

    if service_detection:
        command.append("-sV")

    command.append(target)

    print("\n[SCAN]")
    print(" ".join(command))

    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    print(result.stdout)


def main():

    if len(sys.argv) != 2:
        print("Usage:")
        print("  sudo python3 reconnaissance_traffic.py <experiment_number>")
        print()
        print("Available experiments:")
        for number, profile in PROFILES.items():
            print(f"  RECON_{number:03d} - {profile['name']}")
        sys.exit(1)

    experiment = int(sys.argv[1])

    if experiment not in PROFILES:
        print(f"Unknown experiment: {experiment}")
        sys.exit(1)

    profile = PROFILES[experiment]

    print("=" * 70)
    print(f"ZASO RECONNAISSANCE EXPERIMENT RECON_{experiment:03d}")
    print("=" * 70)

    print(f"Profile          : {profile['name']}")
    print(f"Source           : {ATTACKER}")
    print(f"Targets          : {len(profile['targets'])}")
    print(f"Ports            : {profile['ports']}")
    print(f"Service discovery: {profile['service_detection']}")

    print("\nStarting scans...\n")

    for target_name in profile["targets"]:

        target_ip = TARGETS[target_name]

        print("-" * 60)
        print(f"Target: {target_name} ({target_ip})")

        run_nmap(
            target_ip,
            profile["ports"],
            profile["service_detection"],
        )

        delay = random.uniform(*profile["delay"])

        print(f"Waiting {delay:.2f} seconds...")
        time.sleep(delay)

    print("\n" + "=" * 70)
    print(f"RECON_{experiment:03d} COMPLETE")
    print("=" * 70)


if __name__ == "__main__":
    main()
