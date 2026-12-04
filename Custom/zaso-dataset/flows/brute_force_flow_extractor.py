#!/usr/bin/env python3

import subprocess
from collections import defaultdict
from pathlib import Path

import pandas as pd


CAPTURE_DIR = Path("/home/ayush/zaso-dataset/captures/brute_force")
OUTPUT = Path("/home/ayush/zaso-dataset/flows/brute_force_flows.csv")

FLOW_TIMEOUT = 60


def get_packets(pcap):
    command = [
        "tshark",
        "-n",
        "-r",
        str(pcap),
        "-Y",
        "ip && tcp",
        "-T",
        "fields",
        "-E",
        "separator=|",
        "-E",
        "quote=n",
        "-E",
        "header=n",
        "-e",
        "frame.time_epoch",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "tcp.srcport",
        "-e",
        "tcp.dstport",
        "-e",
        "ip.proto",
        "-e",
        "frame.len",
        "-e",
        "tcp.flags",
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
    )

    packets = []

    for line in result.stdout.splitlines():
        fields = line.split("|")

        if len(fields) < 8:
            continue

        try:
            timestamp = float(fields[0])
            src_ip = fields[1]
            dst_ip = fields[2]
            src_port = int(fields[3]) if fields[3] else 0
            dst_port = int(fields[4]) if fields[4] else 0
            protocol = int(fields[5])
            frame_len = int(fields[6])
            tcp_flags = fields[7]

            if not src_ip or not dst_ip:
                continue

            packets.append(
                {
                    "timestamp": timestamp,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "frame_len": frame_len,
                    "tcp_flags": tcp_flags,
                }
            )

        except ValueError:
            continue

    return packets


def flow_key(packet):
    endpoint_a = (
        packet["src_ip"],
        packet["src_port"],
    )

    endpoint_b = (
        packet["dst_ip"],
        packet["dst_port"],
    )

    if endpoint_a <= endpoint_b:
        return (
            endpoint_a,
            endpoint_b,
            packet["protocol"],
        )

    return (
        endpoint_b,
        endpoint_a,
        packet["protocol"],
    )


def create_flows(packets, experiment_id, pcap_name):
    flows = defaultdict(list)

    for packet in packets:
        flows[flow_key(packet)].append(packet)

    records = []

    for flow_id, (_, flow_packets) in enumerate(
        flows.items(),
        start=1,
    ):
        flow_packets.sort(
            key=lambda x: x["timestamp"]
        )

        first = flow_packets[0]
        last = flow_packets[-1]

        forward_src = first["src_ip"]
        forward_dst = first["dst_ip"]
        forward_src_port = first["src_port"]
        forward_dst_port = first["dst_port"]

        forward_packets = 0
        backward_packets = 0
        forward_bytes = 0
        backward_bytes = 0

        for packet in flow_packets:
            if (
                packet["src_ip"] == forward_src
                and packet["dst_ip"] == forward_dst
                and packet["src_port"] == forward_src_port
                and packet["dst_port"] == forward_dst_port
            ):
                forward_packets += 1
                forward_bytes += packet["frame_len"]
            else:
                backward_packets += 1
                backward_bytes += packet["frame_len"]

        total_packets = (
            forward_packets + backward_packets
        )
        total_bytes = (
            forward_bytes + backward_bytes
        )

        duration = last["timestamp"] - first["timestamp"]

        if duration > 0:
            packets_per_sec = (
                total_packets / duration
            )
            bytes_per_sec = (
                total_bytes / duration
            )
        else:
            packets_per_sec = 0
            bytes_per_sec = 0

        records.append(
            {
                "experiment_id": experiment_id,
                "flow_id": flow_id,
                "pcap_file": pcap_name,
                "timestamp": first["timestamp"],
                "src_ip": forward_src,
                "dst_ip": forward_dst,
                "src_port": forward_src_port,
                "dst_port": forward_dst_port,
                "protocol": first["protocol"],
                "flow_duration": duration,
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "forward_packets": forward_packets,
                "backward_packets": backward_packets,
                "forward_bytes": forward_bytes,
                "backward_bytes": backward_bytes,
                "packets_per_sec": packets_per_sec,
                "bytes_per_sec": bytes_per_sec,
                "label": "MALICIOUS",
                "attack_type": "BRUTE_FORCE",
                "behavior": "SSH_AUTHENTICATION_ATTEMPT",
            }
        )

    return records


def main():
    print("\n========================================")
    print(" ZASO BRUTE FORCE FLOW EXTRACTOR")
    print("========================================")
    print(f"Capture directory: {CAPTURE_DIR}")
    print(f"Output:            {OUTPUT}\n")

    pcap_files = sorted(
        CAPTURE_DIR.glob("BF_*.pcap")
    )

    if not pcap_files:
        print("No BF_*.pcap files found.")
        return

    all_records = []
    total_packets = 0

    for pcap in pcap_files:
        experiment_id = pcap.stem

        print("----------------------------------------")
        print(f"Experiment: {experiment_id}")
        print(f"PCAP:       {pcap}")

        packets = get_packets(pcap)
        total_packets += len(packets)

        print(
            f"IPv4 TCP packets extracted: "
            f"{len(packets)}"
        )

        records = create_flows(
            packets,
            experiment_id,
            pcap.name,
        )

        print(
            f"Flows created: {len(records)}"
        )

        all_records.extend(records)

    if not all_records:
        print("\nNo flows were created.")
        return

    df = pd.DataFrame(all_records)

    # Keep experiments grouped and flow IDs deterministic.
    df = df.sort_values(
        ["experiment_id", "flow_id"]
    ).reset_index(drop=True)

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    df.to_csv(
        OUTPUT,
        index=False,
    )

    print("\n========================================")
    print("          COMBINED FLOW SUMMARY")
    print("========================================")

    print(
        f"\nPCAPs processed:    {len(pcap_files)}"
    )
    print(
        f"Total IPv4 TCP packets: {total_packets}"
    )
    print(
        f"Total flows:        {len(df)}"
    )

    print("\nFlows by experiment:")
    print(
        df["experiment_id"].value_counts()
        .sort_index()
    )

    print("\nAttack type:")
    print(
        df["attack_type"].value_counts()
    )

    print("\nLabel:")
    print(
        df["label"].value_counts()
    )

    print("\nDestination ports:")
    print(
        df["dst_port"].value_counts()
    )

    print("\nProtocol:")
    print(
        df["protocol"].value_counts()
    )

    print("\nFlow statistics:")
    print(
        df[
            [
                "flow_duration",
                "total_packets",
                "total_bytes",
                "forward_packets",
                "backward_packets",
                "packets_per_sec",
                "bytes_per_sec",
            ]
        ].describe()
    )

    print("\nFirst 10 flows:")
    print(
        df.head(10).to_string(
            index=False
        )
    )

    print("\n========================================")
    print("       EXTRACTION COMPLETE")
    print("========================================")
    print(f"Output: {OUTPUT}\n")


if __name__ == "__main__":
    main()

