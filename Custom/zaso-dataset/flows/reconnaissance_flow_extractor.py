#!/usr/bin/env python3

import csv
import subprocess
from collections import defaultdict
from pathlib import Path


CAPTURE_DIR = Path.home() / "zaso-dataset/captures/reconnaissance"
OUTPUT_FILE = Path.home() / "zaso-dataset/flows/reconnaissance_flows.csv"

FLOW_TIMEOUT = 60.0

PCAP_EXPERIMENTS = {
    "reconnaissance.pcap": "RECON_001",
    "recon_002.pcap": "RECON_002",
    "recon_003.pcap": "RECON_003",
    "recon_004.pcap": "RECON_004",
    "recon_005.pcap": "RECON_005",
    "recon_006.pcap": "RECON_006",
    "recon_007.pcap": "RECON_007",
}

TSHARK_FIELDS = [
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags",
]


def extract_packets(pcap_file):
    command = [
        "tshark",
        "-r",
        str(pcap_file),
        "-T",
        "fields",
    ]

    for field in TSHARK_FIELDS:
        command.extend(["-e", field])

    command.extend([
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f",
    ])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
    )

    reader = csv.DictReader(result.stdout.splitlines())

    packets = []

    for row in reader:

        if not row.get("ip.src") or not row.get("ip.dst"):
            continue

        if not row.get("frame.time_epoch") or not row.get("frame.len"):
            continue

        protocol_number = row.get("ip.proto", "")

        if row.get("tcp.srcport") or row.get("tcp.dstport"):
            protocol = "TCP"
            src_port = row.get("tcp.srcport", "")
            dst_port = row.get("tcp.dstport", "")

        elif row.get("udp.srcport") or row.get("udp.dstport"):
            protocol = "UDP"
            src_port = row.get("udp.srcport", "")
            dst_port = row.get("udp.dstport", "")

        elif protocol_number == "1":
            protocol = "ICMP"
            src_port = ""
            dst_port = ""

        else:
            continue

        packets.append({
            "timestamp": float(row["frame.time_epoch"]),
            "frame_length": int(row["frame.len"]),
            "source_ip": row["ip.src"],
            "destination_ip": row["ip.dst"],
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": protocol,
            "tcp_flags": row.get("tcp.flags", ""),
        })

    return packets


def get_flow_key(packet):

    src = (
        packet["source_ip"],
        packet["source_port"],
    )

    dst = (
        packet["destination_ip"],
        packet["destination_port"],
    )

    endpoints = sorted([src, dst])

    return (
        endpoints[0][0],
        endpoints[0][1],
        endpoints[1][0],
        endpoints[1][1],
        packet["protocol"],
    )


def build_flows(packets):

    grouped = defaultdict(list)

    for packet in packets:
        grouped[get_flow_key(packet)].append(packet)

    flows = []

    for _, flow_packets in grouped.items():

        flow_packets.sort(
            key=lambda packet: packet["timestamp"]
        )

        current_flow = []
        previous_timestamp = None

        for packet in flow_packets:

            timestamp = packet["timestamp"]

            if (
                previous_timestamp is not None
                and timestamp - previous_timestamp > FLOW_TIMEOUT
            ):

                if current_flow:
                    flows.append(current_flow)

                current_flow = []

            current_flow.append(packet)
            previous_timestamp = timestamp

        if current_flow:
            flows.append(current_flow)

    return flows


def determine_behavior(packets):

    destination_ports = {
        int(packet["destination_port"])
        for packet in packets
        if packet["destination_port"].isdigit()
    }

    tcp_packets = [
        packet
        for packet in packets
        if packet["protocol"] == "TCP"
    ]

    syn_packets = 0
    syn_ack_packets = 0

    for packet in tcp_packets:

        flags = packet["tcp_flags"]

        if not flags:
            continue

        try:
            flags_value = int(flags, 16)
        except ValueError:
            continue

        syn = bool(flags_value & 0x02)
        ack = bool(flags_value & 0x10)

        if syn:
            syn_packets += 1

            if ack:
                syn_ack_packets += 1

    # Service/version discovery generally produces
    # substantially more TCP traffic than a simple SYN scan.
    if len(packets) > max(len(destination_ports) * 2, 4):
        return "SERVICE_DISCOVERY"

    # Multiple destination ports indicate scanning behavior.
    if len(destination_ports) > 1:
        return "TCP_SYN_SCAN"

    # A single service/port targeted repeatedly.
    if syn_packets > 0:
        return "TARGETED_SCAN"

    return "RECON_ACTIVITY"


def calculate_features(flows, experiment_id, pcap_name):

    dataset = []

    for flow_id, packets in enumerate(flows, start=1):

        packets.sort(
            key=lambda packet: packet["timestamp"]
        )

        first_packet = packets[0]
        last_packet = packets[-1]

        start_time = first_packet["timestamp"]
        end_time = last_packet["timestamp"]

        duration = end_time - start_time

        total_packets = len(packets)

        total_bytes = sum(
            packet["frame_length"]
            for packet in packets
        )

        packets_per_second = (
            total_packets / duration
            if duration > 0
            else 0
        )

        bytes_per_second = (
            total_bytes / duration
            if duration > 0
            else 0
        )

        first_src = first_packet["source_ip"]
        first_dst = first_packet["destination_ip"]

        forward_packets = 0
        backward_packets = 0
        forward_bytes = 0
        backward_bytes = 0

        for packet in packets:

            if (
                packet["source_ip"] == first_src
                and packet["destination_ip"] == first_dst
            ):

                forward_packets += 1
                forward_bytes += packet["frame_length"]

            else:

                backward_packets += 1
                backward_bytes += packet["frame_length"]

        behavior = determine_behavior(packets)

        dataset.append({

            "flow_id": flow_id,

            "experiment_id": experiment_id,

            "pcap_file": pcap_name,

            "timestamp": start_time,

            "source_ip": first_src,

            "destination_ip": first_dst,

            "source_port": first_packet["source_port"],

            "destination_port": first_packet["destination_port"],

            "protocol": first_packet["protocol"],

            "flow_duration": round(duration, 6),

            "total_packets": total_packets,

            "total_bytes": total_bytes,

            "forward_packets": forward_packets,

            "backward_packets": backward_packets,

            "forward_bytes": forward_bytes,

            "backward_bytes": backward_bytes,

            "packets_per_second": round(
                packets_per_second,
                6
            ),

            "bytes_per_second": round(
                bytes_per_second,
                6
            ),

            "label": "MALICIOUS",

            "attack_type": "RECONNAISSANCE",

            "behavior": behavior,

        })

    return dataset


def process_pcap(pcap_name, experiment_id):

    pcap_file = CAPTURE_DIR / pcap_name

    if not pcap_file.exists():

        print(f"[!] Missing: {pcap_file}")

        return []

    print("\n" + "-" * 70)
    print(f"Processing {experiment_id}")
    print(f"PCAP: {pcap_name}")
    print("-" * 70)

    packets = extract_packets(pcap_file)

    print(f"IPv4 packets extracted: {len(packets)}")

    flows = build_flows(packets)

    print(f"Flows generated: {len(flows)}")

    dataset = calculate_features(
        flows,
        experiment_id,
        pcap_name,
    )

    behavior_counts = defaultdict(int)

    for row in dataset:
        behavior_counts[row["behavior"]] += 1

    print("Behavior distribution:")

    for behavior, count in sorted(
        behavior_counts.items()
    ):
        print(f"    {behavior}: {count}")

    return dataset


def main():

    print("=" * 70)
    print("ZASO RECONNAISSANCE MULTI-EXPERIMENT EXTRACTOR")
    print("=" * 70)

    all_rows = []

    for pcap_name, experiment_id in PCAP_EXPERIMENTS.items():

        rows = process_pcap(
            pcap_name,
            experiment_id,
        )

        all_rows.extend(rows)

    if not all_rows:

        print("\n[!] No flows generated.")
        return

    fieldnames = [
        "flow_id",
        "experiment_id",
        "pcap_file",
        "timestamp",
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
        "flow_duration",
        "total_packets",
        "total_bytes",
        "forward_packets",
        "backward_packets",
        "forward_bytes",
        "backward_bytes",
        "packets_per_second",
        "bytes_per_second",
        "label",
        "attack_type",
        "behavior",
    ]

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()

        writer.writerows(all_rows)

    print("\n" + "=" * 70)
    print("EXTRACTION COMPLETE")
    print("=" * 70)

    print(f"Output : {OUTPUT_FILE}")
    print(f"Rows   : {len(all_rows)}")

    experiment_counts = defaultdict(int)

    for row in all_rows:
        experiment_counts[row["experiment_id"]] += 1

    print("\nExperiment distribution:")

    for experiment_id, count in sorted(
        experiment_counts.items()
    ):
        print(
            f"    {experiment_id}: {count}"
        )

    behavior_counts = defaultdict(int)

    for row in all_rows:
        behavior_counts[row["behavior"]] += 1

    print("\nBehavior distribution:")

    for behavior, count in sorted(
        behavior_counts.items()
    ):
        print(
            f"    {behavior}: {count}"
        )

    print("=" * 70)


if __name__ == "__main__":
    main()
