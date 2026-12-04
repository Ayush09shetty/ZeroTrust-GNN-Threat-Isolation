#!/usr/bin/env python3

import csv
from pathlib import Path

METADATA = Path(
    "/home/ayush/zaso-dataset/metadata/experiments.csv"
)

FIELDS = [
    "Experiment_ID",
    "Start_Time",
    "End_Time",
    "Source",
    "Destination",
    "Destination_Port",
    "Activity",
    "Label",
    "Attack_Type",
    "PCAP_File",
    "Duration_Seconds",
    "Attempts",
    "Bursts",
]


def main():
    if not METADATA.exists():
        print(f"Metadata file not found: {METADATA}")
        return

    with METADATA.open("r", newline="") as f:
        rows = list(csv.reader(f))

    if not rows:
        print("Metadata file is empty.")
        return

    fixed = []

    for row in rows[1:]:
        if not row:
            continue

        # Older experiments have 11 columns.
        # Newer brute-force experiments have 13.
        if len(row) == 11:
            row.extend(["", ""])
        elif len(row) > len(FIELDS):
            print(
                f"Warning: ignoring extra columns in row "
                f"for experiment {row[0]}"
            )
            row = row[:len(FIELDS)]

        while len(row) < len(FIELDS):
            row.append("")

        fixed.append(row)

    # Write a clean, consistent CSV.
    with METADATA.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(FIELDS)
        writer.writerows(fixed)

    print("\n========================================")
    print("   EXPERIMENT METADATA FIXED")
    print("========================================")
    print(f"File: {METADATA}")
    print(f"Experiments: {len(fixed)}")
    print("\nColumns:")
    print(",".join(FIELDS))
    print("\nCurrent experiments:")

    for row in fixed:
        print(
            f"  {row[0]} | "
            f"label={row[7]} | "
            f"attack={row[8]} | "
            f"attempts={row[11] or 'N/A'} | "
            f"bursts={row[12] or 'N/A'}"
        )

    print("\nMetadata structure is now consistent.")
    print("========================================\n")


if __name__ == "__main__":
    main()

