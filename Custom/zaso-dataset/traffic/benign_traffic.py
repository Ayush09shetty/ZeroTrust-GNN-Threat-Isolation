#!/usr/bin/env python3

import random
import time


def run(host, command):
    print(f"[BENIGN] {host.name:<10} -> {command}")
    host.cmd(command)


def background(host, command):
    print(f"[BENIGN] {host.name:<10} -> {command}")
    host.cmd(command + " >/dev/null 2>&1 &")


def generate_benign_traffic(net, duration=300):
    """
    Generate varied BENIGN traffic for the ZASO enterprise topology.

    Recommended first collection: 300 seconds (5 minutes).
    """

    print("\n========================================")
    print("     ZASO BENIGN TRAFFIC GENERATOR")
    print("========================================")
    print(f"Duration: {duration} seconds\n")

    pcs = [net.get(f"pc{i}") for i in range(1, 11)]

    # Services present in enterprise_network.py:
    # web       = 10.10.20.10:80
    # db        = 10.10.20.20
    # dns       = 10.10.20.30:53
    # fileserver= 10.10.20.40:8000
    # sshserver = 10.10.20.50:22
    # publicweb = 10.10.30.10:80
    # api       = 10.10.30.20:8080

    profiles = {
        "web_user": ["internal", "public", "api", "dns"],
        "developer": ["internal", "api", "ssh", "files", "dns"],
        "office_user": ["internal", "public", "dns", "files"],
        "admin": ["internal", "dns", "ssh", "api", "files", "public"],
    }

    pc_profiles = {}
    role_names = list(profiles.keys())
    for i, pc in enumerate(pcs):
        pc_profiles[pc.name] = role_names[i % len(role_names)]

    start = time.time()
    iteration = 0

    def do_activity(pc, activity):
        if activity == "internal":
            background(
                pc,
                "curl -s --max-time 3 http://10.10.20.10/"
            )

        elif activity == "public":
            background(
                pc,
                "curl -s --max-time 3 http://10.10.30.10/"
            )

        elif activity == "api":
            endpoint = random.choice(["/", "/api", "/status", "/health"])
            background(
                pc,
                f"curl -s --max-time 3 "
                f"http://10.10.30.20:8080{endpoint}"
            )

        elif activity == "files":
            background(
                pc,
                "curl -s --max-time 3 http://10.10.20.40:8000/"
            )

        elif activity == "dns":
            domain = random.choice([
                "internal.local",
                "public.local",
                "api.internal.local",
            ])
            background(
                pc,
                f"nslookup {domain} 10.10.20.30"
            )

        elif activity == "ssh":
            background(
                pc,
                "ssh -o ConnectTimeout=3 "
                "-o StrictHostKeyChecking=no "
                "-o BatchMode=yes "
                "10.10.20.50 exit"
            )

        elif activity == "ping":
            destination = random.choice([
                "10.10.20.10",
                "10.10.20.20",
                "10.10.20.30",
                "10.10.20.40",
                "10.10.20.50",
                "10.10.30.10",
                "10.10.30.20",
            ])
            background(
                pc,
                f"ping -c 2 -W 1 {destination}"
            )

    try:
        while time.time() - start < duration:
            iteration += 1

            print(
                f"\n--- Benign iteration {iteration} "
                f"({int(time.time() - start)}s elapsed) ---"
            )

            for pc in pcs:
                role = pc_profiles[pc.name]
                allowed = profiles[role]

                # Each PC performs 1-3 different normal activities.
                activities = random.sample(
                    allowed,
                    k=random.randint(1, min(3, len(allowed)))
                )

                # Occasionally perform a normal connectivity check.
                if random.random() < 0.35:
                    activities.append("ping")

                for activity in activities:
                    do_activity(pc, activity)
                    time.sleep(random.uniform(0.05, 0.25))

            # Random pause creates natural traffic variation.
            pause = random.uniform(3.0, 7.0)
            print(f"[BENIGN] Waiting {pause:.1f}s before next burst...")
            time.sleep(pause)

    except KeyboardInterrupt:
        print("\n[BENIGN] Generator interrupted by user.")

    finally:
        elapsed = int(time.time() - start)
        print("\n========================================")
        print("     BENIGN TRAFFIC GENERATION DONE")
        print("========================================")
        print(f"Elapsed time: {elapsed} seconds")
        print(f"Iterations:   {iteration}")
        print("========================================\n")


if __name__ == "__main__":
    print(
        "This module is designed to be imported by "
        "the ZASO Mininet enterprise topology."
    )
