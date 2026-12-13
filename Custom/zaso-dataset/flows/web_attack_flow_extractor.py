#!/usr/bin/env python3
import csv
import re
import subprocess
from collections import defaultdict
from pathlib import Path

CAPTURE_DIR = Path.home() / "zaso-dataset" / "captures" / "web_attack"
OUTPUT_FILE = Path.home() / "zaso-dataset" / "flows" / "web_attack_flows.csv"

WINDOW_SECONDS = 5.0
WEB_PORTS = {80, 8080, 8000}

PROFILE_BY_INDEX = {
    1: "sqli",
    2: "traversal",
    3: "command_injection",
    0: "web_burst",
}


def experiment_profile(experiment_id):
    match = re.search(r"(\d+)$", experiment_id or "")
    if not match:
        return "unknown"
    return PROFILE_BY_INDEX[int(match.group(1)) % 4]


def tshark_packets(pcap):
    fields = [
        "frame.time_epoch", "frame.len", "ip.src", "ip.dst", "ip.proto",
        "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack",
        "tcp.flags.fin", "tcp.flags.reset", "http.request.method",
        "http.request.uri",
    ]

    cmd = ["tshark", "-r", str(pcap), "-Y", "ip && tcp", "-T", "fields"]
    for field in fields:
        cmd += ["-e", field]
    cmd += ["-E", "separator=\t", "-E", "occurrence=f", "-E", "header=n"]

    result = subprocess.run(cmd, capture_output=True, text=True, check=True)

    for line in result.stdout.splitlines():
        parts = line.split("\t")
        parts += [""] * (len(fields) - len(parts))
        yield dict(zip(fields, parts[:len(fields)]))


def to_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def to_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def service_direction(src, sport, dst, dport):
    """Return attacker/client -> server direction and service port.

    A request has destination port in WEB_PORTS. A response has source port
    in WEB_PORTS. For unusual traffic, fall back to the first observed tuple.
    """
    sport_i = to_int(sport)
    dport_i = to_int(dport)

    if dport_i in WEB_PORTS:
        return src, dst, dport_i

    if sport_i in WEB_PORTS:
        return dst, src, sport_i

    return src, dst, dport_i


def window_key(src, sport, dst, dport, timestamp):
    client, server, service_port = service_direction(src, sport, dst, dport)
    pair = tuple(sorted((client, server)))
    window_start = int(timestamp // WINDOW_SECONDS) * WINDOW_SECONDS
    return pair, service_port, window_start


def extract_pcap(pcap):
    experiment_id = pcap.stem.upper()
    profile = experiment_profile(experiment_id)

    windows = defaultdict(list)
    packet_count = 0

    for packet in tshark_packets(pcap):
        ts = to_float(packet["frame.time_epoch"])
        src, dst = packet["ip.src"], packet["ip.dst"]
        sport, dport = packet["tcp.srcport"], packet["tcp.dstport"]

        if not src or not dst or not sport or not dport:
            continue

        key = window_key(src, sport, dst, dport, ts)

        packet["_ts"] = ts
        packet["_len"] = to_int(packet["frame.len"])
        packet["_sport"] = to_int(sport)
        packet["_dport"] = to_int(dport)
        windows[key].append(packet)
        packet_count += 1

    rows = []

    for (pair, service_port, _window), packets in sorted(windows.items()):
        client_ip, server_ip = pair

        # Determine which member is the client by the known WEB service port.
        # Every request has client ephemeral source port -> service destination.
        # If the lexical pair order is server/client, swap accordingly.
        first_request = next(
            (
                p for p in packets
                if p["_dport"] == service_port
                and p["_sport"] != service_port
            ),
            None,
        )

        if first_request:
            client_ip = first_request["ip.src"]
            server_ip = first_request["ip.dst"]

        times = [p["_ts"] for p in packets]
        duration = max(times) - min(times)

        forward_packets = backward_packets = 0
        forward_bytes = backward_bytes = 0
        syn = ack = fin = rst = 0
        http_requests = http_get = 0
        uri_lengths = []
        methods = set()

        for p in packets:
            is_forward = p["ip.src"] == client_ip and p["_dport"] == service_port

            if is_forward:
                forward_packets += 1
                forward_bytes += p["_len"]
            else:
                backward_packets += 1
                backward_bytes += p["_len"]

            syn += to_int(p["tcp.flags.syn"])
            ack += to_int(p["tcp.flags.ack"])
            fin += to_int(p["tcp.flags.fin"])
            rst += to_int(p["tcp.flags.reset"])

            method = p["http.request.method"]
            uri = p["http.request.uri"]

            if method:
                http_requests += 1
                methods.add(method.upper())
                if method.upper() == "GET":
                    http_get += 1

            if uri:
                uri_lengths.append(len(uri))

        total_packets = forward_packets + backward_packets
        total_bytes = forward_bytes + backward_bytes

        rows.append({
            "flow_id": f"{experiment_id}_{int(min(times) * 1000)}_{len(rows):04d}",
            "experiment_id": experiment_id,
            "pcap_file": pcap.name,
            "timestamp": min(times),
            "source_ip": client_ip,
            "destination_ip": server_ip,
            "source_port": 0,
            "destination_port": service_port,
            "protocol": "TCP",
            "flow_duration": round(duration, 6),
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "forward_packets": forward_packets,
            "backward_packets": backward_packets,
            "forward_bytes": forward_bytes,
            "backward_bytes": backward_bytes,
            "packets_per_sec": round(total_packets / max(duration, 0.001), 6),
            "bytes_per_sec": round(total_bytes / max(duration, 0.001), 6),
            "tcp_syn": syn,
            "tcp_ack": ack,
            "tcp_fin": fin,
            "tcp_rst": rst,
            "http_requests": http_requests,
            "http_get_requests": http_get,
            "http_unique_methods": len(methods),
            "avg_uri_length": round(sum(uri_lengths) / len(uri_lengths), 3)
            if uri_lengths else 0.0,
            "max_uri_length": max(uri_lengths) if uri_lengths else 0,
            "label": "MALICIOUS",
            "attack_type": "WEB_ATTACK",
            "profile": profile,
        })

    return packet_count, rows


def main():
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    pcaps = sorted(CAPTURE_DIR.glob("WEB_*.pcap"))

    if not pcaps:
        print(f"[ERROR] No WEB_ATTACK PCAP files found in {CAPTURE_DIR}")
        return 1

    all_rows = []

    for pcap in pcaps:
        print(f"\n[+] Processing {pcap.name}")
        try:
            packets, rows = extract_pcap(pcap)
        except subprocess.CalledProcessError as exc:
            print(f"[ERROR] TShark failed for {pcap.name}: {exc.stderr.strip()}")
            continue

        print(f"    IPv4 TCP packets: {packets}")
        print(f"    5-second samples: {len(rows)}")
        if rows:
            print(f"    profile: {rows[0]['profile']}")
        all_rows.extend(rows)

    if not all_rows:
        print("[ERROR] No samples extracted.")
        return 1

    with OUTPUT_FILE.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
        writer.writeheader()
        writer.writerows(all_rows)

    counts = defaultdict(int)
    for row in all_rows:
        counts[row["profile"]] += 1

    print("\n" + "=" * 60)
    print("WEB_ATTACK EXTRACTION COMPLETE")
    print("=" * 60)
    print(f"PCAPs processed : {len(pcaps)}")
    print(f"Total samples   : {len(all_rows)}")
    print(f"Output          : {OUTPUT_FILE}")

    print("\nProfile distribution:")
    for profile, count in sorted(counts.items()):
        print(f"  {profile:<20} {count}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

