from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch

BASE_DIR = Path(__file__).resolve().parent
DATASET = BASE_DIR.parent / "zaso-dataset" / "flows" / "zaso_master_dataset.csv"
GRAPH_FILE = BASE_DIR / "temporal_graphs" / "zaso_temporal_graphs.pt"
PREDICTIONS = BASE_DIR / "temporal_gnn_results" / "test_predictions.csv"
METADATA = BASE_DIR / "temporal_graphs" / "metadata.json"

FORBIDDEN_MODEL_COLUMNS = {
    "flow_id",
    "experiment_id",
    "pcap_file",
    "timestamp",
    "source_ip",
    "destination_ip",
    "label",
    "attack_type",
    "behavior",
    "profile",
    "window_id",
}


def main() -> None:
    metadata = json.loads(METADATA.read_text(encoding="utf-8"))
    graphs = torch.load(GRAPH_FILE, map_location="cpu", weights_only=False)
    dataset = pd.read_csv(DATASET)

    edge_features = set(metadata["edge_features"])
    node_features = metadata["node_features"]
    metadata_columns = set(dataset.columns) - edge_features

    print("TEMPORAL GNN FEATURE AUDIT")
    print("=" * 70)
    print(f"Graphs checked: {len(graphs)}")
    print(f"Node features: {node_features}")
    print(f"Edge features: {metadata['edge_features']}")
    print()

    forbidden_in_edges = sorted(edge_features & FORBIDDEN_MODEL_COLUMNS)
    print(f"Forbidden metadata/label columns in edge features: {forbidden_in_edges or 'none'}")
    print(f"Label column used only for graph y: {'attack_type' not in edge_features}")
    print(f"Experiment ID used only for grouping/metadata: {'experiment_id' not in edge_features}")
    print(f"Window ID used only for grouping/metadata: {'window_id' not in edge_features}")
    print(f"Timestamp used only for windowing: {'timestamp' not in edge_features}")

    finite = all(
        bool(torch.isfinite(graph.x).all() and torch.isfinite(graph.edge_attr).all())
        for graph in graphs
    )
    print(f"All node/edge tensors finite: {finite}")
    print(f"Graph dimensions consistent: {len({graph.x.shape[1] for graph in graphs}) == 1 and len({graph.edge_attr.shape[1] for graph in graphs}) == 1}")

    print("\nFeature construction notes:")
    print("- protocol is normalized during graph building but is not included in edge_features.")
    print("- node 'connections' duplicates node 'degree' by construction.")
    print("- node total_packets and total_bytes sum both endpoint views, so each flow contributes to both nodes.")
    print("- unique_ports uses destination_port for outgoing and incoming rows; source_port is not used in node statistics.")

    if PREDICTIONS.exists():
        predictions = pd.read_csv(PREDICTIONS)
        errors = predictions[predictions["actual"] != predictions["predicted"]]
        print(f"\nPrediction errors found: {len(errors)}")
        if not errors.empty:
            print(errors.to_string(index=False))

            for row in errors.itertuples(index=False):
                matching = [
                    graph for graph in graphs
                    if str(graph.experiment_id) == str(row.experiment_id)
                    and int(graph.window_id) == int(row.window_id)
                ]
                if matching:
                    graph = matching[0]
                    print(
                        f"Error graph {row.experiment_id}/window {row.window_id}: "
                        f"nodes={graph.num_nodes}, edges={graph.num_edges}, flows={graph.num_flows}"
                    )

    report = {
        "graphs_checked": len(graphs),
        "forbidden_edge_features": forbidden_in_edges,
        "label_in_edge_features": "attack_type" in edge_features,
        "experiment_id_in_edge_features": "experiment_id" in edge_features,
        "window_id_in_edge_features": "window_id" in edge_features,
        "timestamp_in_edge_features": "timestamp" in edge_features,
        "all_tensors_finite": finite,
        "node_feature_count": len(node_features),
        "edge_feature_count": len(edge_features),
    }
    (BASE_DIR / "temporal_feature_audit.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(f"\nSaved audit: {BASE_DIR / 'temporal_feature_audit.json'}")


if __name__ == "__main__":
    main()