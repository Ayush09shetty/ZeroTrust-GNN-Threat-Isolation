#!/usr/bin/env python3

import csv
import subprocess
from collections import defaultdict
from pathlib import Path


CAPTURE_DIR = Path.home() / "zaso-dataset/captures/benign"
OUTPUT_FILE = Path.home() / "zaso-dataset/flows/benign_flows.csv"

PCAP_FILES = [
    CAPTURE_DIR / "users_benign.pcap",
    CAPTURE_DIR / "servers_benign.pcap",
    CAPTURE_DIR / "dmz_benign.pcap",
    CAPTURE_DIR / "attack_benign.pcap",
]

# Maximum inactivity allowed before a new flow is created.
FLOW_TIMEOUT = 60.0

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


def extract_packets_from_pcap(pcap_file):
    """Extract IPv4 packets from one PCAP using TShark."""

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

    print(f"\nReading: {pcap_file}")

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True,
        )
    except FileNotFoundError:
        raise RuntimeError(
            "TShark is not installed. "
            "Install it using: sudo apt install tshark"
        )
    except subprocess.CalledProcessError as error:
        print(error.stderr)
        raise RuntimeError(
            f"TShark failed while reading {pcap_file}"
        )

    lines = result.stdout.splitlines()

    if not lines:
        return []

    reader = csv.DictReader(lines)
    packets = []

    for row in reader:

        # Ignore ARP, IPv6 and other non-IPv4 packets.
        if not row.get("ip.src") or not row.get("ip.dst"):
            continue

        timestamp = row.get("frame.time_epoch", "")
        frame_length = row.get("frame.len", "")

        if not timestamp or not frame_length:
            continue

        src_ip = row["ip.src"]
        dst_ip = row["ip.dst"]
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

        tcp_flags = row.get("tcp.flags", "")

        packets.append({
            "timestamp": float(timestamp),
            "frame_length": int(frame_length),
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": protocol,
            "tcp_flags": tcp_flags,
        })

    print(f"IPv4 packets extracted: {len(packets)}")

    return packets


def get_flow_key(packet):
    """
    Create a bidirectional flow key.

    The ordering is normalized so that:

        A -> B

    and

        B -> A

    belong to the same flow.
    """

    src_ip = packet["source_ip"]
    dst_ip = packet["destination_ip"]
    src_port = packet["source_port"]
    dst_port = packet["destination_port"]
    protocol = packet["protocol"]

    endpoint_a = (src_ip, src_port)
    endpoint_b = (dst_ip, dst_port)

    endpoints = sorted([endpoint_a, endpoint_b])

    return (
        endpoints[0][0],
        endpoints[0][1],
        endpoints[1][0],
        endpoints[1][1],
        protocol,
    )


def build_flows_from_pcap(packets, pcap_name):
    """
    Build flows from one PCAP.

    A new flow is created when the same communication tuple
    has been inactive for more than FLOW_TIMEOUT seconds.
    """

    grouped = defaultdict(list)

    for packet in packets:
        key = get_flow_key(packet)
        grouped[key].append(packet)

    flows = []

    for key, flow_packets in grouped.items():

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
                    flows.append({
                        "pcap_file": pcap_name,
                        "packets": current_flow,
                    })

                current_flow = []

            current_flow.append(packet)
            previous_timestamp = timestamp

        if current_flow:
            flows.append({
                "pcap_file": pcap_name,
                "packets": current_flow,
            })

    return flows


def calculate_flow_features(flow_records):
    """Calculate ML-friendly features for every flow."""

    dataset = []

    flow_id = 1

    for record in flow_records:

        packets = record["packets"]
        pcap_name = record["pcap_file"]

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

        # Count forward and backward packets.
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

        dataset.append({
            "flow_id": flow_id,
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
                4,
            ),

            "bytes_per_second": round(
                bytes_per_second,
                4,
            ),

            "label": "BENIGN",
            "attack_type": "BENIGN",
        })

        flow_id += 1

    return dataset


def main():

    print("\n========================================")
    print("       ZASO FLOW EXTRACTOR")
    print("========================================")

    print(f"\nCapture directory:")
    print(CAPTURE_DIR)

    print(f"\nFlow timeout:")
    print(f"{FLOW_TIMEOUT} seconds")

    print(f"\nOutput:")
    print(OUTPUT_FILE)

    all_flow_records = []

    total_packets = 0

    # -------------------------------------------------
    # Process every PCAP independently.
    # -------------------------------------------------

    for pcap_file in PCAP_FILES:

        if not pcap_file.exists():

            print(
                f"\nWARNING: PCAP not found:"
                f" {pcap_file}"
            )

            continue

        packets = extract_packets_from_pcap(
            pcap_file
        )

        total_packets += len(packets)

        pcap_flows = build_flows_from_pcap(
            packets,
            pcap_file.name,
        )

        print(
            f"Flows created from "
            f"{pcap_file.name}: "
            f"{len(pcap_flows)}"
        )

        all_flow_records.extend(
            pcap_flows
        )

    print("\n========================================")
    print("FLOW EXTRACTION SUMMARY")
    print("========================================")

    print(
        f"Total IPv4 packets: "
        f"{total_packets}"
    )

    print(
        f"Total flows: "
        f"{len(all_flow_records)}"
    )

    if not all_flow_records:

        print("\nNo flows were extracted.")

        return

    # -------------------------------------------------
    # Calculate features.
    # -------------------------------------------------

    dataset = calculate_flow_features(
        all_flow_records
    )

    # -------------------------------------------------
    # Save dataset.
    # -------------------------------------------------

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    fieldnames = [
        "flow_id",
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
    ]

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

        writer.writerows(dataset)

    print("\n========================================")
    print("       EXTRACTION COMPLETE")
    print("========================================")

    print(
        f"\nCreated: {OUTPUT_FILE}"
    )

    print(
        f"Flows written: {len(dataset)}"
    )

    # -------------------------------------------------
    # Basic statistics.
    # -------------------------------------------------

    protocol_counts = defaultdict(int)

    for row in dataset:
        protocol_counts[
            row["protocol"]
        ] += 1

    print("\nProtocol distribution:")

    for protocol, count in sorted(
        protocol_counts.items()
    ):
        print(
            f"  {protocol:<8} {count}"
        )

    print("\n========================================\n")


if __name__ == "__main__":
    main()
