from pathlib import Path

import torch

from train_temporal_gnn import normalize_graphs, split_indices

BASE_DIR = Path(__file__).resolve().parent
GRAPH_FILE = BASE_DIR / "temporal_graphs" / "zaso_temporal_graphs.pt"
OUTPUT_FILE = BASE_DIR / "temporal_gnn_results" / "feature_normalization.pt"

graphs = torch.load(GRAPH_FILE, map_location="cpu", weights_only=False)
train_indices, _, _ = split_indices(graphs)
train_graphs = [graphs[index] for index in train_indices]
node_mean, node_std, edge_mean, edge_std = normalize_graphs(train_graphs)
torch.save(
    {
        "node_mean": node_mean,
        "node_std": node_std,
        "edge_mean": edge_mean,
        "edge_std": edge_std,
    },
    OUTPUT_FILE,
)
print(f"Saved training normalization statistics to {OUTPUT_FILE}")
