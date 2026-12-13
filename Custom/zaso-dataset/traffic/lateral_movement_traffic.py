#!/usr/bin/env python3

import os
import random
import shlex
import time


PROFILES = {
    "ssh_slow": {
        "source": "pc1",
        "target": "10.10.20.50",
        "port": 22,
        "connections_per_burst": (1, 2),
        "pause_between_connections": (2.0, 4.0),
        "pause_between_bursts": (5.0, 8.0),
    },
    "ssh_medium": {
        "source": "pc1",
        "target": "10.10.20.50",
        "port": 22,
        "connections_per_burst": (2, 4),
        "pause_between_connections": (0.8, 1.8),
        "pause_between_bursts": (2.5, 5.0),
    },
    "ssh_burst": {
        "source": "pc1",
        "target": "10.10.20.50",
        "port": 22,
        "connections_per_burst": (4, 7),
        "pause_between_connections": (0.2, 0.6),
        "pause_between_bursts": (1.5, 3.0),
    },
}


def run_profile(source_node, profile_name="ssh_medium", duration=60, target_ip=None):
    if profile_name not in PROFILES:
        raise ValueError(
            f"Unknown profile: {profile_name}. "
            f"Available: {', '.join(PROFILES)}"
        )

    password = os.environ.get("ZASO_LATERAL_PASSWORD")
    if not password:
        raise RuntimeError(
            "ZASO_LATERAL_PASSWORD is not set."
        )

    profile = PROFILES[profile_name].copy()
    # The enterprise topology selects the actual compromised workstation.
    # Override the profile default so LAT_002/003 really originate from
    # pc5/pc8 instead of always using pc1.
    if source_node is not None:
        profile["source"] = source_node.name
    if target_ip:
        profile["target"] = target_ip
    start = time.time()
    attempts = 0
    bursts = 0

    print("=" * 40)
    print("       LATERAL MOVEMENT")
    print("=" * 40)
    print(f"Profile : {profile_name}")
    print(f"Source  : {profile['source']}")
    print(f"Target  : {profile['target']}:{profile['port']}")
    print(f"Duration: {duration}s")
    print()

    # Quote the password safely for the shell inside the Mininet host.
    quoted_password = shlex.quote(password)

    while time.time() - start < duration:
        burst_size = random.randint(
            profile["connections_per_burst"][0],
            profile["connections_per_burst"][1],
        )

        bursts += 1

        print(
            f"[LATERAL] Burst {bursts}: "
            f"{burst_size} SSH session(s)"
        )

        for _ in range(burst_size):
            if time.time() - start >= duration:
                break

            # Deliberately use the known lab credential so this is
            # remote-login traffic, not password-guessing/brute force.
            command = (
                f"sshpass -p {quoted_password} ssh "
                "-o StrictHostKeyChecking=no "
                "-o UserKnownHostsFile=/dev/null "
                "-o ConnectTimeout=3 "
                "-o ConnectionAttempts=1 "
                "-o NumberOfPasswordPrompts=1 "
                "zaso_user@10.10.20.50 "
                "'echo ZASO_LATERAL_SESSION >/dev/null; exit'"
            )

            source_node.cmd(
                command + " >/dev/null 2>&1 &"
            )

            attempts += 1

            time.sleep(
                random.uniform(
                    profile["pause_between_connections"][0],
                    profile["pause_between_connections"][1],
                )
            )

        time.sleep(
            random.uniform(
                profile["pause_between_bursts"][0],
                profile["pause_between_bursts"][1],
            )
        )

    elapsed = time.time() - start

    print()
    print("=" * 40)
    print("LATERAL MOVEMENT COMPLETE")
    print("=" * 40)
    print(f"Sessions : {attempts}")
    print(f"Bursts   : {bursts}")
    print(f"Elapsed  : {elapsed:.1f}s")

    return {
        "attempts": attempts,
        "bursts": bursts,
        "elapsed": elapsed,
    }

