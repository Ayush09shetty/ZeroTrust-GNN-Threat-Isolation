#!/usr/bin/env python3

import pandas as pd
from pathlib import Path

FLOW_DIR = Path("/home/ayush/zaso-dataset/flows")

FILES = {
    "BENIGN": "benign_flows.csv",
    "RECONNAISSANCE": "reconnaissance_flows.csv",
    "BRUTE_FORCE": "brute_force_flows.csv",
    "DoS": "dos_flows.csv",
    "WEB_ATTACK": "web_attack_flows.csv",
    "LATERAL_MOVEMENT": "lateral_movement_flows.csv",
}

print("=" * 80)
print("ZASO DATASET AUDIT")
print("=" * 80)

datasets = {}

for label, filename in FILES.items():

    path = FLOW_DIR / filename

    print("\n" + "-" * 80)
    print(f"{label}")
    print(f"File: {path}")

    if not path.exists():
        print("STATUS: MISSING")
        continue

    df = pd.read_csv(path)
    datasets[label] = df

    print(f"Rows    : {len(df)}")
    print(f"Columns : {len(df.columns)}")
    print(f"Shape   : {df.shape}")

    if "label" in df.columns:
        print(f"Labels  : {df['label'].value_counts().to_dict()}")

    if "attack_type" in df.columns:
        print(
            f"Attack types: "
            f"{df['attack_type'].value_counts().to_dict()}"
        )

    if "experiment_id" in df.columns:
        print(
            f"Experiments: "
            f"{df['experiment_id'].nunique()}"
        )

    print("\nColumns:")
    for i, col in enumerate(df.columns, 1):
        print(f"  {i:2d}. {col}")


# ----------------------------------------------------------------------
# Schema comparison
# ----------------------------------------------------------------------

print("\n")
print("=" * 80)
print("SCHEMA COMPARISON")
print("=" * 80)

all_columns = set()

for df in datasets.values():
    all_columns.update(df.columns)

all_columns = sorted(all_columns)

print(f"\nTotal unique column names: {len(all_columns)}")

print("\nColumn presence:")
print()

for column in all_columns:

    present = [
        name
        for name, df in datasets.items()
        if column in df.columns
    ]

    missing = [
        name
        for name in datasets
        if column not in datasets[name].columns
    ]

    print(f"{column}")
    print(f"  Present: {', '.join(present)}")

    if missing:
        print(f"  Missing: {', '.join(missing)}")


# ----------------------------------------------------------------------
# Common columns
# ----------------------------------------------------------------------

print("\n")
print("=" * 80)
print("COMMON COLUMNS")
print("=" * 80)

if datasets:

    common_columns = set.intersection(
        *(set(df.columns) for df in datasets.values())
    )

    for column in sorted(common_columns):
        print(f"  {column}")

    print(f"\nTotal common columns: {len(common_columns)}")


# ----------------------------------------------------------------------
# Dataset sizes
# ----------------------------------------------------------------------

print("\n")
print("=" * 80)
print("DATASET SIZE SUMMARY")
print("=" * 80)

total = 0

for name, df in datasets.items():

    count = len(df)
    total += count

    print(f"{name:20s}: {count:6d}")

print("-" * 40)
print(f"{'TOTAL':20s}: {total:6d}")


# ----------------------------------------------------------------------
# Missing values
# ----------------------------------------------------------------------

print("\n")
print("=" * 80)
print("MISSING VALUES")
print("=" * 80)

for name, df in datasets.items():

    missing = df.isna().sum()

    missing = missing[missing > 0]

    print(f"\n{name}:")

    if len(missing) == 0:
        print("  No missing values")
    else:
        for column, count in missing.items():
            print(f"  {column}: {count}")


# ----------------------------------------------------------------------
# Duplicate rows
# ----------------------------------------------------------------------

print("\n")
print("=" * 80)
print("DUPLICATES")
print("=" * 80)

for name, df in datasets.items():

    duplicates = df.duplicated().sum()

    print(f"{name:20s}: {duplicates} duplicate rows")


# ----------------------------------------------------------------------
# Data types
# ----------------------------------------------------------------------

print("\n")
print("=" * 80)
print("DATA TYPES")
print("=" * 80)

for name, df in datasets.items():

    print(f"\n{name}")

    for column, dtype in df.dtypes.items():
        print(f"  {column:30s} {dtype}")


# ----------------------------------------------------------------------
# Experiment distribution
# ----------------------------------------------------------------------

print("\n")
print("=" * 80)
print("EXPERIMENT DISTRIBUTION")
print("=" * 80)

for name, df in datasets.items():

    if "experiment_id" not in df.columns:
        continue

    print(f"\n{name}")

    print(
        df["experiment_id"]
        .value_counts()
        .sort_index()
        .to_string()
    )


# ----------------------------------------------------------------------
# Final recommended ML feature candidates
# ----------------------------------------------------------------------

print("\n")
print("=" * 80)
print("POTENTIAL ML FEATURES")
print("=" * 80)

feature_candidates = [
    "flow_duration",
    "total_packets",
    "total_bytes",
    "forward_packets",
    "backward_packets",
    "forward_bytes",
    "backward_bytes",
    "packets_per_sec",
    "bytes_per_sec",
    "tcp_syn",
    "tcp_ack",
    "tcp_fin",
    "tcp_rst",
    "icmp_requests",
    "icmp_replies",
    "http_requests",
    "http_get_requests",
    "http_unique_methods",
    "avg_uri_length",
    "max_uri_length",
    "ssh_connections",
    "unique_source_ports",
]

print()

for feature in feature_candidates:

    present = [
        name
        for name, df in datasets.items()
        if feature in df.columns
    ]

    if present:
        print(
            f"{feature:25s} "
            f"{len(present)}/{len(datasets)} datasets"
        )

print("\n")
print("=" * 80)
print("AUDIT COMPLETE")
print("=" * 80)
