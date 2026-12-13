from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from torch_geometric.data import Data

BASE_DIR = Path(__file__).resolve().parent.parent
DATASET = BASE_DIR / "zaso-dataset" / "flows" / "zaso_master_dataset.csv"
OUTPUT_DIR = Path(__file__).resolve().parent / "graphs"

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
    return "DOS" if normalized in {"DOS", "DO_S"} else normalized

def normalize_protocol(value: object) -> str:
    normalized = str(value or "").strip().upper()
    return {"1": "ICMP", "6": "TCP", "17": "UDP"}.get(
        normalized, normalized or "UNKNOWN"
    )

def build_node_features(group: pd.DataFrame, nodes: list[str]) -> np.ndarray:
    features = []
    for node in nodes:
        outgoing = group[group["source_ip"].astype(str) == node]
        incoming = group[group["destination_ip"].astype(str) == node]
        unique_ports = set(outgoing["destination_port"].tolist()) | set(
            incoming["destination_port"].tolist()
        )
        features.append(
            [
                len(outgoing) + len(incoming),
                len(incoming),
                len(outgoing),
                outgoing["total_packets"].sum() + incoming["total_packets"].sum(),
                outgoing["total_bytes"].sum() + incoming["total_bytes"].sum(),
                len(outgoing) + len(incoming),
                outgoing["destination_ip"].astype(str).nunique(),
                incoming["source_ip"].astype(str).nunique(),
                len(unique_ports),
            ]
        )
    return np.asarray(features, dtype=np.float32)

def build_graph(experiment_id: str, group: pd.DataFrame) -> Data:
    nodes = sorted(
        set(group["source_ip"].astype(str))
        | set(group["destination_ip"].astype(str))
    )
    node_to_id = {node: index for index, node in enumerate(nodes)}

    edge_index = [
        [node_to_id[str(row.source_ip)], node_to_id[str(row.destination_ip)]]
        for row in group.itertuples(index=False)
    ]
    edge_features = group[EDGE_FEATURES].to_numpy(dtype=np.float32)

    class_counts = group["attack_type"].value_counts()
    graph_label = CLASS_MAPPING[class_counts.index[0]]

    graph = Data(
        x=torch.tensor(build_node_features(group, nodes), dtype=torch.float32),
        edge_index=torch.tensor(edge_index, dtype=torch.long).t().contiguous(),
        edge_attr=torch.tensor(edge_features, dtype=torch.float32),
        y=torch.tensor([graph_label], dtype=torch.long),
    )
    graph.experiment_id = experiment_id
    graph.node_ips = nodes
    graph.num_flows = len(group)
    return graph

def main() -> None:
    if not DATASET.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(DATASET)
    required = EDGE_FEATURES + ["experiment_id", "source_ip", "destination_ip", "attack_type"]
    missing = [column for column in required if column not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    df["attack_type"] = df["attack_type"].map(normalize_attack_type)
    unknown = sorted(set(df["attack_type"]) - set(CLASS_MAPPING))
    if unknown:
        raise ValueError(f"Unknown attack classes: {unknown}")
    df["protocol"] = df["protocol"].map(normalize_protocol)

    for column in EDGE_FEATURES:
        df[column] = pd.to_numeric(df[column], errors="coerce")
        df[column] = df[column].replace([np.inf, -np.inf], np.nan).fillna(0)
    for column in ("packets_per_sec", "bytes_per_sec"):
        df[column] = np.log1p(df[column].clip(lower=0))

    graphs = [
        build_graph(str(experiment_id), group)
        for experiment_id, group in df.groupby("experiment_id", sort=True)
    ]
    output_file = OUTPUT_DIR / "zaso_experiment_graphs.pt"
    torch.save(graphs, output_file)

    metadata = {
        "class_names": CLASS_NAMES,
        "class_mapping": CLASS_MAPPING,
        "edge_features": EDGE_FEATURES,
        "node_features": NODE_FEATURE_NAMES,
        "num_graphs": len(graphs),
        "dataset_rows": len(df),
    }
    with (OUTPUT_DIR / "graph_metadata.json").open("w", encoding="utf-8") as file:
        json.dump(metadata, file, indent=2)

    summary = pd.DataFrame(
        [
            {
                "experiment_id": graph.experiment_id,
                "class": CLASS_NAMES[graph.y.item()],
                "nodes": graph.num_nodes,
                "edges": graph.num_edges,
                "node_features": graph.num_node_features,
                "edge_features": graph.edge_attr.shape[1],
                "flows": graph.num_flows,
            }
            for graph in graphs
        ]
    )
    summary.to_csv(OUTPUT_DIR / "graph_summary.csv", index=False)

    print(f"Dataset rows: {len(df)}")
    print(f"Graphs created: {len(graphs)}")
    print(f"Saved graphs: {output_file}")
    print(summary.to_string(index=False))

if __name__ == "__main__":
    main()