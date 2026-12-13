#!/usr/bin/env python3

import subprocess
import pandas as pd
from pathlib import Path
from collections import defaultdict

CAPTURE_DIR = Path("/home/ayush/zaso-dataset/captures/lateral_movement")
OUTPUT_FILE = Path("/home/ayush/zaso-dataset/flows/lateral_movement_flows.csv")

EXPERIMENTS = {
    "LAT_001": {
        "source_ip": "10.10.10.11",
        "profile": "ssh_slow",
    },
    "LAT_002": {
        "source_ip": "10.10.10.15",
        "profile": "ssh_medium",
    },
    "LAT_003": {
        "source_ip": "10.10.10.18",
        "profile": "ssh_burst",
    },
    "LAT_004": {
        "source_ip": "10.10.10.12",
        "profile": "ssh_slow",
    },
    "LAT_005": {
        "source_ip": "10.10.10.13",
        "profile": "ssh_medium",
    },
    "LAT_006": {
        "source_ip": "10.10.10.16",
        "profile": "ssh_burst",
    },
    "LAT_007": {
        "source_ip": "10.10.10.19",
        "profile": "ssh_medium",
    },
}

DEST_IP = "10.10.20.50"
DEST_PORT = 22
WINDOW_SECONDS = 5


def extract_packets(pcap_file, source_ip):
    """Extract SSH packets between the source workstation and SSH server."""

    cmd = [
        "tshark",
        "-r", str(pcap_file),
        "-Y",
        f"ip.addr == {source_ip} && "
        f"ip.addr == {DEST_IP} && "
        f"tcp.port == {DEST_PORT}",
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "frame.len",
        "-e", "tcp.flags",
    ]

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True
    )

    packets = []

    for line in result.stdout.splitlines():

        parts = line.split("\t")

        if len(parts) < 7:
            continue

        try:
            timestamp = float(parts[0])
            src_ip = parts[1]
            dst_ip = parts[2]
            src_port = int(parts[3])
            dst_port = int(parts[4])
            frame_len = int(parts[5])
            tcp_flags = int(parts[6], 16)

            packets.append({
                "timestamp": timestamp,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": src_port,
                "destination_port": dst_port,
                "frame_len": frame_len,
                "tcp_flags": tcp_flags,
            })

        except (ValueError, IndexError):
            continue

    return packets


def create_windows(packets, experiment_id, pcap_file, profile):
    """Aggregate packets into 5-second temporal windows."""

    if not packets:
        return []

    packets.sort(key=lambda x: x["timestamp"])

    start_time = packets[0]["timestamp"]

    windows = defaultdict(list)

    for packet in packets:

        window_id = int(
            (packet["timestamp"] - start_time) // WINDOW_SECONDS
        )

        windows[window_id].append(packet)

    rows = []

    for window_id, window_packets in sorted(windows.items()):

        timestamps = [
            p["timestamp"]
            for p in window_packets
        ]

        duration = max(timestamps) - min(timestamps)

        if duration <= 0:
            duration = 0.001

        total_packets = len(window_packets)

        total_bytes = sum(
            p["frame_len"]
            for p in window_packets
        )

        forward = [
            p for p in window_packets
            if p["source_ip"] != DEST_IP
        ]

        backward = [
            p for p in window_packets
            if p["source_ip"] == DEST_IP
        ]

        forward_packets = len(forward)
        backward_packets = len(backward)

        forward_bytes = sum(
            p["frame_len"]
            for p in forward
        )

        backward_bytes = sum(
            p["frame_len"]
            for p in backward
        )

        syn = sum(
            1 for p in window_packets
            if p["tcp_flags"] & 0x02
        )

        ack = sum(
            1 for p in window_packets
            if p["tcp_flags"] & 0x10
        )

        fin = sum(
            1 for p in window_packets
            if p["tcp_flags"] & 0x01
        )

        rst = sum(
            1 for p in window_packets
            if p["tcp_flags"] & 0x04
        )

        unique_source_ports = len({
            p["source_port"]
            for p in forward
        })

        ssh_connections = sum(
            1 for p in forward
            if p["tcp_flags"] & 0x02
        )

        rows.append({

            "flow_id":
                f"{experiment_id}_W{window_id + 1:03d}",

            "experiment_id":
                experiment_id,

            "pcap_file":
                pcap_file.name,

            "timestamp":
                min(timestamps),

            "source_ip":
                forward[0]["source_ip"]
                if forward else "",

            "destination_ip":
                DEST_IP,

            "source_port":
                0,

            "destination_port":
                DEST_PORT,

            "protocol":
                "TCP",

            "flow_duration":
                duration,

            "total_packets":
                total_packets,

            "total_bytes":
                total_bytes,

            "forward_packets":
                forward_packets,

            "backward_packets":
                backward_packets,

            "forward_bytes":
                forward_bytes,

            "backward_bytes":
                backward_bytes,

            "packets_per_sec":
                total_packets / duration,

            "bytes_per_sec":
                total_bytes / duration,

            "tcp_syn":
                syn,

            "tcp_ack":
                ack,

            "tcp_fin":
                fin,

            "tcp_rst":
                rst,

            "ssh_connections":
                ssh_connections,

            "unique_source_ports":
                unique_source_ports,

            "label":
                "MALICIOUS",

            "attack_type":
                "LATERAL_MOVEMENT",

            "profile":
                profile,
        })

    return rows


def main():

    all_rows = []

    print("=" * 60)
    print("LATERAL MOVEMENT FLOW EXTRACTION")
    print("=" * 60)

    for experiment_id, config in EXPERIMENTS.items():

        pcap_file = CAPTURE_DIR / f"{experiment_id}.pcap"

        if not pcap_file.exists():

            print(
                f"[WARNING] Missing PCAP: {pcap_file}"
            )

            continue

        print()
        print(f"[+] Processing {experiment_id}")
        print(f"    PCAP   : {pcap_file}")
        print(f"    Source : {config['source_ip']}")
        print(f"    Profile: {config['profile']}")

        packets = extract_packets(
            pcap_file,
            config["source_ip"]
        )

        print(
            f"    Packets: {len(packets)}"
        )

        rows = create_windows(
            packets,
            experiment_id,
            pcap_file,
            config["profile"]
        )

        print(
            f"    Windows: {len(rows)}"
        )

        all_rows.extend(rows)

    if not all_rows:

        print(
            "\n[ERROR] No flows extracted."
        )

        return

    df = pd.DataFrame(all_rows)

    df = df.sort_values(
        ["experiment_id", "timestamp"]
    ).reset_index(drop=True)

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print()
    print("=" * 60)
    print("EXTRACTION COMPLETE")
    print("=" * 60)

    print(
        f"Experiments : {df['experiment_id'].nunique()}"
    )

    print(
        f"Total flows : {len(df)}"
    )

    print(
        f"Output      : {OUTPUT_FILE}"
    )

    print()
    print("Experiment distribution:")

    print(
        df["experiment_id"].value_counts()
        .sort_index()
    )

    print()
    print("Profile distribution:")

    print(
        df["profile"].value_counts()
    )

    print()
    print("Label distribution:")

    print(
        df["label"].value_counts()
    )

    print()
    print("Attack type distribution:")

    print(
        df["attack_type"].value_counts()
    )


if __name__ == "__main__":
    main()
