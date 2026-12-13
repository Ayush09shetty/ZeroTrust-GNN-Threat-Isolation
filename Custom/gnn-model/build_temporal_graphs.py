from __future__ import annotations

import json
import os
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch_geometric.data import Data

BASE_DIR = Path(__file__).resolve().parent.parent
DATASET = Path(os.environ.get("ZASO_DATASET", BASE_DIR / "zaso-dataset" / "flows" / "zaso_master_dataset.csv"))
OUTPUT_DIR = Path(os.environ.get("ZASO_GRAPH_DIR", Path(__file__).resolve().parent / "temporal_graphs"))
WINDOW_SECONDS = 5

CLASS_NAMES = [
    "BENIGN",
    "RECONNAISSANCE",
    "BRUTE_FORCE",
    "DOS",
    "WEB_ATTACK",
    "LATERAL_MOVEMENT",
]
CLASS_MAPPING = {name: index for index, name in enumerate(CLASS_NAMES)}

EDGE_FEATURES = [
    "source_port",
    "destination_port",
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

NODE_FEATURE_NAMES = [
    "degree",
    "in_degree",
    "out_degree",
    "total_packets",
    "total_bytes",
    "connections",
    "unique_destinations",
    "unique_sources",
    "unique_ports",
]


def normalize_attack_type(value: object) -> str:
    normalized = str(value or "").strip().upper().replace("-", "_")
    return "DOS" if normalized in {"DOS", "DO_S", "DO S"} else normalized


def normalize_protocol(value: object) -> str:
    normalized = str(value or "").strip().upper()
    return {"1": "ICMP", "6": "TCP", "17": "UDP"}.get(
        normalized, normalized or "UNKNOWN"
    )


def build_node_features(group: pd.DataFrame, nodes: list[str]) -> np.ndarray:
    features = []
    source_ips = group["source_ip"].astype(str)
    destination_ips = group["destination_ip"].astype(str)
    for node in nodes:
        outgoing = group[source_ips == node]
        incoming = group[destination_ips == node]
        ports = set(outgoing["destination_port"].tolist()) | set(
            incoming["destination_port"].tolist()
        )
        connections = len(outgoing) + len(incoming)
        features.append(
            [
                connections,
                len(incoming),
                len(outgoing),
                outgoing["total_packets"].sum() + incoming["total_packets"].sum(),
                outgoing["total_bytes"].sum() + incoming["total_bytes"].sum(),
                connections,
                outgoing["destination_ip"].astype(str).nunique(),
                incoming["source_ip"].astype(str).nunique(),
                len(ports),
            ]
        )
    return np.asarray(features, dtype=np.float32)


def build_window_graph(experiment_id: str, window_id: int, group: pd.DataFrame) -> Data:
    nodes = sorted(
        set(group["source_ip"].astype(str))
        | set(group["destination_ip"].astype(str))
    )
    node_to_id = {node: index for index, node in enumerate(nodes)}
    edge_index = [
        [node_to_id[str(row.source_ip)], node_to_id[str(row.destination_ip)]]
        for row in group.itertuples(index=False)
    ]
    class_counts = group["attack_type"].value_counts()
    if len(class_counts) != 1:
        raise ValueError(f"Mixed labels in {experiment_id} window {window_id}: {class_counts.to_dict()}; provide verified window labels")
    graph_label = CLASS_MAPPING[class_counts.index[0]]

    graph = Data(
        x=torch.tensor(build_node_features(group, nodes), dtype=torch.float32),
        edge_index=torch.tensor(edge_index, dtype=torch.long).t().contiguous(),
        edge_attr=torch.tensor(group[EDGE_FEATURES].to_numpy(dtype=np.float32)),
        y=torch.tensor([graph_label], dtype=torch.long),
    )
    graph.experiment_id = experiment_id
    graph.window_id = int(window_id)
    graph.node_ips = nodes
    graph.num_flows = len(group)
    graph.start_timestamp = float(group["timestamp"].min())
    graph.end_timestamp = float(group["timestamp"].max())
    return graph


def main() -> None:
    if not DATASET.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET}")
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(DATASET)
    required = EDGE_FEATURES + [
        "experiment_id",
        "source_ip",
        "destination_ip",
        "attack_type",
        "protocol",
        "timestamp",
    ]
    missing = [column for column in required if column not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    df["attack_type"] = df["attack_type"].map(normalize_attack_type)
    unknown = sorted(set(df["attack_type"]) - set(CLASS_MAPPING))
    if unknown:
        raise ValueError(f"Unknown classes: {unknown}")
    df["protocol"] = df["protocol"].map(normalize_protocol)
    df["timestamp"] = pd.to_numeric(df["timestamp"], errors="coerce")
    if df["timestamp"].isna().any() or not np.isfinite(df["timestamp"]).all():
        raise ValueError("Missing or invalid timestamps; repair the source data before building graphs")
    if df["experiment_id"].isna().any() or (df["experiment_id"].astype(str).str.strip() == "").any():
        raise ValueError("Missing experiment IDs")

    for column in EDGE_FEATURES:
        df[column] = pd.to_numeric(df[column], errors="coerce")
        df[column] = df[column].replace([np.inf, -np.inf], np.nan)
        if df[column].isna().any():
            raise ValueError(f"{column} has {df[column].isna().sum()} missing or invalid values; verify extraction instead of silently replacing them with zero")
    for column in ("packets_per_sec", "bytes_per_sec"):
        df[column] = np.log1p(df[column].clip(lower=0))

    graphs = []
    experiment_counts: dict[str, int] = {}
    for experiment_id, experiment in df.groupby("experiment_id", sort=True):
        experiment = experiment.sort_values("timestamp").copy()
        experiment["relative_time"] = experiment["timestamp"] - experiment["timestamp"].min()
        experiment["window_id"] = (experiment["relative_time"] // WINDOW_SECONDS).astype(int)
        for window_id, group in experiment.groupby("window_id", sort=True):
            if len(group) == 0:
                continue
            graph = build_window_graph(str(experiment_id), int(window_id), group)
            graphs.append(graph)
            experiment_counts[str(experiment_id)] = experiment_counts.get(str(experiment_id), 0) + 1

    output_file = OUTPUT_DIR / "zaso_temporal_graphs.pt"
    torch.save(graphs, output_file)
    metadata = {
        "class_names": CLASS_NAMES,
        "class_mapping": CLASS_MAPPING,
        "edge_features": EDGE_FEATURES,
        "node_features": NODE_FEATURE_NAMES,
        "window_seconds": WINDOW_SECONDS,
        "num_experiments": len(experiment_counts),
        "num_graphs": len(graphs),
        "graphs_per_experiment": experiment_counts,
    }
    with (OUTPUT_DIR / "metadata.json").open("w", encoding="utf-8") as file:
        json.dump(metadata, file, indent=2)

    summary = pd.DataFrame(
        [
            {
                "experiment_id": graph.experiment_id,
                "window_id": graph.window_id,
                "class": CLASS_NAMES[graph.y.item()],
                "nodes": graph.num_nodes,
                "edges": graph.num_edges,
                "flows": graph.num_flows,
                "start_timestamp": graph.start_timestamp,
                "end_timestamp": graph.end_timestamp,
            }
            for graph in graphs
        ]
    )
    summary.to_csv(OUTPUT_DIR / "temporal_graph_summary.csv", index=False)

    print("=" * 70)
    print("ZASO TEMPORAL GRAPH BUILDER")
    print("=" * 70)
    print(f"Dataset rows : {len(df)}")
    print(f"Experiments  : {len(experiment_counts)}")
    print(f"Graphs       : {len(graphs)}")
    print(f"Window size  : {WINDOW_SECONDS} seconds")
    print(f"Output       : {output_file}")
    print("\nGraph class distribution:")
    print(summary["class"].value_counts().reindex(CLASS_NAMES, fill_value=0).to_string())
    print("\nGraphs per experiment:")
    print(pd.Series(experiment_counts).sort_index().to_string())


if __name__ == "__main__":
    main()