#!/usr/bin/env python3

import os
import glob
import subprocess

import pandas as pd


# ============================================================
# CONFIGURATION
# ============================================================

CAPTURE_DIR = "/home/ayush/zaso-dataset/captures/dos"
OUTPUT_FILE = "/home/ayush/zaso-dataset/flows/dos_flows.csv"

# Fixed temporal window for continuous DoS traffic
WINDOW_SIZE = 5.0


# ============================================================
# TSHARK EXTRACTION
# ============================================================

def tshark_fields(pcap):
    fields = [
        "frame.time_epoch",
        "frame.len",
        "ip.src",
        "ip.dst",
        "ip.proto",
        "icmp.type",
        "icmp.code",
    ]

    cmd = [
        "tshark",
        "-r",
        pcap,
        "-Y",
        "ip",
        "-T",
        "fields",
    ]

    for field in fields:
        cmd.extend(["-e", field])

    cmd.extend([
        "-E", "separator=\t",
        "-E", "quote=n",
        "-E", "occurrence=f",
    ])

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=True,
    )

    rows = []

    for line in result.stdout.splitlines():

        parts = line.split("\t")

        while len(parts) < len(fields):
            parts.append("")

        rows.append(
            dict(zip(fields, parts))
        )

    return rows


# ============================================================
# PACKET PARSING
# ============================================================

def extract_packets(pcap):

    rows = tshark_fields(pcap)

    packets = []

    for row in rows:

        try:
            timestamp = float(
                row.get("frame.time_epoch", "")
            )

            frame_len = int(
                row.get("frame.len", "")
            )

            protocol = int(
                row.get("ip.proto", "")
            )

        except (ValueError, TypeError):
            continue

        src = row.get(
            "ip.src",
            ""
        ).strip()

        dst = row.get(
            "ip.dst",
            ""
        ).strip()

        # Ignore anything without IPv4 addresses
        if not src or not dst:
            continue

        packets.append({
            "timestamp": timestamp,
            "frame_len": frame_len,
            "src": src,
            "dst": dst,
            "protocol": protocol,
            "icmp_type": row.get(
                "icmp.type",
                ""
            ).strip(),
            "icmp_code": row.get(
                "icmp.code",
                ""
            ).strip(),
        })

    packets.sort(
        key=lambda x: x["timestamp"]
    )

    return packets


# ============================================================
# CREATE EMPTY WINDOW
# ============================================================

def create_window():

    return {
        "start": None,
        "last": None,

        "source": None,
        "destination": None,

        "protocol": None,

        "total_packets": 0,
        "total_bytes": 0,

        "forward_packets": 0,
        "backward_packets": 0,

        "forward_bytes": 0,
        "backward_bytes": 0,

        "icmp_requests": 0,
        "icmp_replies": 0,
    }


# ============================================================
# ADD PACKET TO WINDOW
# ============================================================

def add_packet(window, packet):

    if window["start"] is None:

        window["start"] = packet["timestamp"]
        window["source"] = packet["src"]
        window["destination"] = packet["dst"]
        window["protocol"] = packet["protocol"]

    window["last"] = packet["timestamp"]

    window["total_packets"] += 1
    window["total_bytes"] += packet["frame_len"]

    # Direction is relative to the first packet
    if (
        packet["src"] == window["source"]
        and packet["dst"] == window["destination"]
    ):

        window["forward_packets"] += 1
        window["forward_bytes"] += packet["frame_len"]

    else:

        window["backward_packets"] += 1
        window["backward_bytes"] += packet["frame_len"]

    # ICMP request
    if packet["icmp_type"] == "8":

        window["icmp_requests"] += 1

    # ICMP reply
    elif packet["icmp_type"] == "0":

        window["icmp_replies"] += 1


# ============================================================
# EXTRACT ONE PCAP
# ============================================================

def extract_pcap(pcap):

    print(
        f"\nProcessing: {pcap}"
    )

    packets = extract_packets(
        pcap
    )

    if not packets:

        print(
            "No IPv4 packets found."
        )

        return []

    experiment_id = os.path.splitext(
        os.path.basename(pcap)
    )[0]

    # --------------------------------------------------------
    # Determine fixed windows
    # --------------------------------------------------------

    first_timestamp = packets[0]["timestamp"]

    windows = {}

    for packet in packets:

        elapsed = (
            packet["timestamp"]
            - first_timestamp
        )

        window_index = int(
            elapsed // WINDOW_SIZE
        )

        if window_index not in windows:

            windows[window_index] = (
                create_window()
            )

        add_packet(
            windows[window_index],
            packet
        )

    # --------------------------------------------------------
    # Convert windows into dataset rows
    # --------------------------------------------------------

    output = []

    for window_index in sorted(
        windows.keys()
    ):

        window = windows[
            window_index
        ]

        duration = max(
            window["last"]
            - window["start"],
            0.0,
        )

        # ----------------------------------------------------
        # Use the full 5-second window for rate calculation
        # ----------------------------------------------------

        rate_duration = WINDOW_SIZE

        packets_per_sec = (
            window["total_packets"]
            / rate_duration
        )

        bytes_per_sec = (
            window["total_bytes"]
            / rate_duration
        )

        flow_id = (
            f"{experiment_id}"
            f"_FLOW_{window_index + 1:04d}"
        )

        output.append({

            # ------------------------------------------------
            # Identification
            # ------------------------------------------------

            "flow_id": flow_id,

            "experiment_id": experiment_id,

            "pcap_file": os.path.basename(
                pcap
            ),

            "timestamp": window["start"],

            # ------------------------------------------------
            # Network information
            # ------------------------------------------------

            "source_ip": window[
                "source"
            ],

            "destination_ip": window[
                "destination"
            ],

            "protocol": window[
                "protocol"
            ],

            # ------------------------------------------------
            # Flow statistics
            # ------------------------------------------------

            "flow_duration": duration,

            "total_packets": window[
                "total_packets"
            ],

            "total_bytes": window[
                "total_bytes"
            ],

            "forward_packets": window[
                "forward_packets"
            ],

            "backward_packets": window[
                "backward_packets"
            ],

            "forward_bytes": window[
                "forward_bytes"
            ],

            "backward_bytes": window[
                "backward_bytes"
            ],

            "packets_per_sec": packets_per_sec,

            "bytes_per_sec": bytes_per_sec,

            # ------------------------------------------------
            # ICMP features
            # ------------------------------------------------

            "icmp_requests": window[
                "icmp_requests"
            ],

            "icmp_replies": window[
                "icmp_replies"
            ],

            # ------------------------------------------------
            # Ground truth
            # ------------------------------------------------

            "label": "MALICIOUS",

            "attack_type": "DoS",
        })

    # --------------------------------------------------------
    # Statistics
    # --------------------------------------------------------

    print(
        f"IPv4 packets extracted: "
        f"{len(packets)}"
    )

    print(
        f"5-second windows created: "
        f"{len(output)}"
    )

    print(
        f"ICMP requests: "
        f"{sum(x['icmp_requests'] for x in output)}"
    )

    print(
        f"ICMP replies: "
        f"{sum(x['icmp_replies'] for x in output)}"
    )

    return output


# ============================================================
# MAIN
# ============================================================

def main():

    pcaps = sorted(
        glob.glob(
            os.path.join(
                CAPTURE_DIR,
                "DOS_*.pcap",
            )
        )
    )

    if not pcaps:

        print(
            "No DOS_*.pcap files found."
        )

        return

    print(
        f"Found {len(pcaps)} DoS PCAP(s)."
    )

    all_flows = []

    for pcap in pcaps:

        flows = extract_pcap(
            pcap
        )

        all_flows.extend(
            flows
        )

    df = pd.DataFrame(
        all_flows
    )

    if not df.empty:

        df = df.sort_values(
            [
                "experiment_id",
                "timestamp",
            ]
        )

    os.makedirs(
        os.path.dirname(
            OUTPUT_FILE
        ),
        exist_ok=True,
    )

    df.to_csv(
        OUTPUT_FILE,
        index=False,
    )

    # ========================================================
    # FINAL SUMMARY
    # ========================================================

    print(
        "\n========================================"
    )

    print(
        "       DoS FLOW EXTRACTION DONE"
    )

    print(
        "========================================"
    )

    print(
        f"PCAPs processed: "
        f"{len(pcaps)}"
    )

    print(
        f"Total flows:    "
        f"{len(df)}"
    )

    print(
        f"Output:         "
        f"{OUTPUT_FILE}"
    )

    if not df.empty:

        print(
            "\nExperiment distribution:"
        )

        print(
            df["experiment_id"]
            .value_counts()
            .sort_index()
        )

        print(
            "\nAttack type:"
        )

        print(
            df["attack_type"]
            .value_counts()
        )

        print(
            "\nLabel distribution:"
        )

        print(
            df["label"]
            .value_counts()
        )

        print(
            "\nICMP totals:"
        )

        print(
            f"Requests: "
            f"{df['icmp_requests'].sum()}"
        )

        print(
            f"Replies:  "
            f"{df['icmp_replies'].sum()}"
        )

        print(
            "\nFlow statistics:"
        )

        print(
            df[
                [
                    "flow_duration",
                    "total_packets",
                    "total_bytes",
                    "packets_per_sec",
                    "bytes_per_sec",
                ]
            ].describe()
        )


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()
