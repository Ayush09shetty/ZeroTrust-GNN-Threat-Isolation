#!/usr/bin/env python3

import pandas as pd
from pathlib import Path

FLOW_DIR = Path("/home/ayush/zaso-dataset/flows")
OUTPUT = FLOW_DIR / "zaso_master_dataset.csv"

DATASETS = {
    "BENIGN": "benign_flows.csv",
    "RECONNAISSANCE": "reconnaissance_flows.csv",
    "BRUTE_FORCE": "brute_force_flows.csv",
    "DoS": "dos_flows.csv",
    "WEB_ATTACK": "web_attack_flows.csv",
    "LATERAL_MOVEMENT": "lateral_movement_flows.csv",
}


# Features that should exist in every normalized row.
# If a feature does not apply to a particular traffic type,
# its value will be 0.
NUMERIC_FEATURES = [
    "flow_duration",
    "total_packets",
    "total_bytes",
    "forward_packets",
    "backward_packets",
    "forward_bytes",
    "backward_bytes",
    "packets_per_sec",
    "bytes_per_sec",

    # TCP
    "tcp_syn",
    "tcp_ack",
    "tcp_fin",
    "tcp_rst",

    # ICMP
    "icmp_requests",
    "icmp_replies",

    # HTTP
    "http_requests",
    "http_get_requests",
    "http_unique_methods",
    "avg_uri_length",
    "max_uri_length",

    # SSH
    "ssh_connections",
    "unique_source_ports",
]


META_COLUMNS = [
    "flow_id",
    "experiment_id",
    "pcap_file",
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "label",
    "attack_type",
    "behavior",
    "profile",
]


def normalize_columns(df):
    """Normalize inconsistent column names."""

    rename_map = {
        "src_ip": "source_ip",
        "dst_ip": "destination_ip",
        "src_port": "source_port",
        "dst_port": "destination_port",

        "packets_per_second": "packets_per_sec",
        "bytes_per_second": "bytes_per_sec",

        "packets/sec": "packets_per_sec",
        "bytes/sec": "bytes_per_sec",
    }

    df = df.rename(columns=rename_map)

    return df


def add_experiment_id(df, dataset_name):
    """
    Add experiment_id where the original extractor did not create one.

    For BENIGN and RECONNAISSANCE, the PCAP filename becomes the
    experiment/session identifier.
    """

    if "experiment_id" not in df.columns:

        if "pcap_file" in df.columns:

            df["experiment_id"] = (
                df["pcap_file"]
                .astype(str)
                .str.replace(".pcap", "", regex=False)
            )

        else:
            df["experiment_id"] = dataset_name

    return df


def normalize_protocol(df):
    """
    Convert protocol values to consistent names.

    Numeric protocol values:
        1  = ICMP
        6  = TCP
        17 = UDP
    """

    if "protocol" not in df.columns:
        df["protocol"] = "UNKNOWN"

    def convert_protocol(value):

        if pd.isna(value):
            return "UNKNOWN"

        value_str = str(value).strip().upper()

        mapping = {
            "1": "ICMP",
            "6": "TCP",
            "17": "UDP",
            "ICMP": "ICMP",
            "TCP": "TCP",
            "UDP": "UDP",
        }

        return mapping.get(value_str, value_str)

    df["protocol"] = df["protocol"].apply(convert_protocol)

    return df


def ensure_columns(df):

    # Add missing metadata columns.
    for column in META_COLUMNS:

        if column not in df.columns:
            df[column] = ""

    # Add missing numeric features as zero.
    for column in NUMERIC_FEATURES:

        if column not in df.columns:
            df[column] = 0

    return df


def clean_numeric_features(df):

    for column in NUMERIC_FEATURES:

        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        ).fillna(0)

    return df


def clean_ports(df):

    for column in [
        "source_port",
        "destination_port"
    ]:

        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        ).fillna(0)

        df[column] = df[column].astype(int)

    return df


def clean_labels(df, dataset_name):

    if "label" not in df.columns:
        df["label"] = ""

    if "attack_type" not in df.columns:
        df["attack_type"] = dataset_name

    df["label"] = (
        df["label"]
        .astype(str)
        .str.upper()
    )

    df["attack_type"] = (
        df["attack_type"]
        .astype(str)
        .str.upper()
    )

    return df


def process_dataset(dataset_name, filename):

    path = FLOW_DIR / filename

    print(f"\n[+] Processing {dataset_name}")
    print(f"    File: {path}")

    if not path.exists():

        print("    WARNING: file not found")
        return None

    df = pd.read_csv(path)

    print(f"    Original rows: {len(df)}")

    df = normalize_columns(df)

    df = add_experiment_id(
        df,
        dataset_name
    )

    df = normalize_protocol(df)

    df = ensure_columns(df)

    df = clean_numeric_features(df)

    df = clean_ports(df)

    df = clean_labels(
        df,
        dataset_name
    )

    # Ensure string metadata is consistent.
    for column in [
        "flow_id",
        "pcap_file",
        "source_ip",
        "destination_ip",
        "behavior",
        "profile",
    ]:

        df[column] = (
            df[column]
            .fillna("")
            .astype(str)
        )

    # Timestamp should be numeric.
    df["timestamp"] = pd.to_numeric(
        df["timestamp"],
        errors="coerce"
    )

    # Create a globally unique ID.
    #
    # Individual extractors can reuse flow IDs such as 0, 1, 2...
    # across datasets, so we prefix the class.
    df["flow_id"] = (
        dataset_name
        + "_"
        + df["flow_id"]
    )

    return df


def main():

    print("=" * 80)
    print("ZASO MASTER DATASET NORMALIZATION")
    print("=" * 80)

    datasets = []

    for dataset_name, filename in DATASETS.items():

        df = process_dataset(
            dataset_name,
            filename
        )

        if df is not None:
            datasets.append(df)

    if not datasets:

        print("\n[ERROR] No datasets found.")
        return

    master = pd.concat(
        datasets,
        ignore_index=True
    )

    # Final column order.
    columns = META_COLUMNS + NUMERIC_FEATURES

    master = master[columns]

    # Sort for reproducibility.
    master = master.sort_values(
        [
            "attack_type",
            "experiment_id",
            "timestamp",
        ],
        na_position="last"
    ).reset_index(drop=True)

    master.to_csv(
        OUTPUT,
        index=False
    )

    print("\n")
    print("=" * 80)
    print("NORMALIZATION COMPLETE")
    print("=" * 80)

    print(f"Output : {OUTPUT}")
    print(f"Rows   : {len(master)}")
    print(f"Columns: {len(master.columns)}")

    print("\nClass distribution:")
    print(
        master["attack_type"]
        .value_counts()
        .to_string()
    )

    print("\nLabel distribution:")
    print(
        master["label"]
        .value_counts()
        .to_string()
    )

    print("\nProtocol distribution:")
    print(
        master["protocol"]
        .value_counts()
        .to_string()
    )

    print("\nExperiments:")
    print(
        master.groupby("attack_type")["experiment_id"]
        .nunique()
        .to_string()
    )

    print("\nMissing values:")
    missing = master.isna().sum()
    missing = missing[missing > 0]

    if len(missing) == 0:
        print("No missing values.")
    else:
        print(missing.to_string())

    print("\n")
    print("=" * 80)
    print("MASTER DATASET READY")
    print("=" * 80)


if __name__ == "__main__":
    main()
