from __future__ import annotations

import json
import os
import random
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from torch import nn
from torch.nn import functional as F
from torch_geometric.loader import DataLoader
from torch_geometric.nn import SAGEConv, global_mean_pool

BASE_DIR = Path(__file__).resolve().parent
GRAPH_FILE = BASE_DIR / "graphs" / "zaso_experiment_graphs.pt"
OUTPUT_DIR = BASE_DIR / "artifacts"
CLASS_NAMES = [
    "BENIGN",
    "RECONNAISSANCE",
    "BRUTE_FORCE",
    "DOS",
    "WEB_ATTACK",
    "LATERAL_MOVEMENT",
]
NUM_CLASSES = len(CLASS_NAMES)
RANDOM_STATE = 42


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def choose_device() -> torch.device:
    requested = os.getenv("ZASO_DEVICE", "auto").lower()
    if requested == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("ZASO_DEVICE=cuda was requested, but CUDA is unavailable.")
    if requested == "cpu":
        return torch.device("cpu")
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


def split_graphs(graphs: list[object]) -> tuple[list[object], list[object], list[object]]:
    """Create group-disjoint splits while retaining every class in each split."""
    from sklearn.model_selection import GroupShuffleSplit

    labels = np.array([int(graph.y.item()) for graph in graphs])
    groups = np.array([str(graph.experiment_id) for graph in graphs])
    all_classes = set(range(NUM_CLASSES))

    def split(indices: np.ndarray, test_size: float, seed_offset: int, min_groups: int) -> tuple[np.ndarray, np.ndarray]:
        best = None
        for attempt in range(1000):
            splitter = GroupShuffleSplit(
                n_splits=1,
                test_size=test_size,
                random_state=RANDOM_STATE + seed_offset + attempt,
            )
            left, right = next(splitter.split(indices, labels[indices], groups=groups[indices]))
            left_indices, right_indices = indices[left], indices[right]
            right_group_counts = {
                class_id: len(set(groups[right_indices][labels[right_indices] == class_id]))
                for class_id in all_classes
            }
            missing = sum(count < min_groups for count in right_group_counts.values())
            missing += len(all_classes - set(labels[left_indices]))
            score = missing * 1000 + abs(len(right_indices) - len(indices) * test_size)
            if best is None or score < best[0]:
                best = (score, left_indices, right_indices)
            if missing == 0:
                break
        if best is None:
            raise RuntimeError("Unable to create a group-disjoint graph split.")
        return best[1], best[2]

    indices = np.arange(len(graphs))
    train_indices, temporary_indices = split(indices, 0.30, 0, 2)
    validation_indices, test_indices = split(temporary_indices, 0.50, 1000, 1)

    train_groups = set(groups[train_indices])
    validation_groups = set(groups[validation_indices])
    test_groups = set(groups[test_indices])
    if train_groups & validation_groups or train_groups & test_groups or validation_groups & test_groups:
        raise RuntimeError("Graph experiment leakage detected.")

    return (
        [graphs[index] for index in train_indices],
        [graphs[index] for index in validation_indices],
        [graphs[index] for index in test_indices],
    )


def normalize_graph_features(graphs: list[object], node_mean: torch.Tensor | None = None, node_std: torch.Tensor | None = None, edge_mean: torch.Tensor | None = None, edge_std: torch.Tensor | None = None):
    if node_mean is None:
        node_values = torch.cat([graph.x for graph in graphs], dim=0)
        node_mean = node_values.mean(dim=0)
        node_std = node_values.std(dim=0).clamp_min(1e-6)
        edge_values = torch.cat([graph.edge_attr for graph in graphs], dim=0)
        edge_mean = edge_values.mean(dim=0)
        edge_std = edge_values.std(dim=0).clamp_min(1e-6)
    for graph in graphs:
        graph.x = (graph.x - node_mean) / node_std
        graph.edge_attr = (graph.edge_attr - edge_mean) / edge_std
    return node_mean, node_std, edge_mean, edge_std


class GraphSAGEClassifier(nn.Module):
    def __init__(self, node_features: int, edge_features: int, hidden_features: int = 64):
        super().__init__()
        self.conv1 = SAGEConv(node_features, hidden_features)
        self.conv2 = SAGEConv(hidden_features, hidden_features)
        self.edge_projection = nn.Sequential(
            nn.Linear(edge_features, hidden_features),
            nn.ReLU(),
            nn.Linear(hidden_features, hidden_features),
        )
        self.classifier = nn.Sequential(
            nn.Linear(hidden_features * 2, hidden_features),
            nn.ReLU(),
            nn.Dropout(0.25),
            nn.Linear(hidden_features, NUM_CLASSES),
        )

    def forward(self, batch):
        node_embeddings = F.relu(self.conv1(batch.x, batch.edge_index))
        node_embeddings = F.dropout(node_embeddings, p=0.2, training=self.training)
        node_embeddings = F.relu(self.conv2(node_embeddings, batch.edge_index))
        graph_embedding = global_mean_pool(node_embeddings, batch.batch)
        edge_embedding = self.edge_projection(batch.edge_attr)
        edge_graph_ids = batch.batch[batch.edge_index[0]]
        edge_embedding = global_mean_pool(edge_embedding, edge_graph_ids)
        return self.classifier(torch.cat([graph_embedding, edge_embedding], dim=1))


def evaluate(model, loader, device, loss_function):
    model.eval()
    labels, predictions = [], []
    total_loss = 0.0
    with torch.no_grad():
        for batch in loader:
            batch = batch.to(device)
            logits = model(batch)
            total_loss += float(loss_function(logits, batch.y.view(-1)).item()) * batch.num_graphs
            labels.extend(batch.y.view(-1).cpu().tolist())
            predictions.extend(logits.argmax(dim=1).cpu().tolist())
    return {
        "loss": total_loss / max(len(labels), 1),
        "accuracy": accuracy_score(labels, predictions),
        "macro_f1": f1_score(labels, predictions, average="macro", zero_division=0),
        "weighted_f1": f1_score(labels, predictions, average="weighted", zero_division=0),
        "labels": labels,
        "predictions": predictions,
    }


def main() -> None:
    set_seed(RANDOM_STATE)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    if not GRAPH_FILE.exists():
        raise FileNotFoundError(f"Graph file not found: {GRAPH_FILE}. Run build_graphs.py first.")

    device = choose_device()
    graphs = torch.load(GRAPH_FILE, weights_only=False)
    train_graphs, validation_graphs, test_graphs = split_graphs(graphs)
    node_mean, node_std, edge_mean, edge_std = normalize_graph_features(train_graphs)
    normalize_graph_features(validation_graphs, node_mean, node_std, edge_mean, edge_std)
    normalize_graph_features(test_graphs, node_mean, node_std, edge_mean, edge_std)

    train_loader = DataLoader(train_graphs, batch_size=8, shuffle=True)
    validation_loader = DataLoader(validation_graphs, batch_size=8)
    test_loader = DataLoader(test_graphs, batch_size=8)

    counts = np.bincount([int(graph.y.item()) for graph in train_graphs], minlength=NUM_CLASSES)
    class_weights = torch.tensor(
        [len(train_graphs) / (NUM_CLASSES * count) if count else 1.0 for count in counts],
        dtype=torch.float32,
        device=device,
    )
    loss_function = nn.CrossEntropyLoss(weight=class_weights)
    model = GraphSAGEClassifier(train_graphs[0].num_node_features, train_graphs[0].edge_attr.shape[1]).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=0.003, weight_decay=1e-4)

    best_state = None
    best_score = -1.0
    history = []
    for epoch in range(1, 301):
        model.train()
        for batch in train_loader:
            batch = batch.to(device)
            optimizer.zero_grad(set_to_none=True)
            loss = loss_function(model(batch), batch.y.view(-1))
            loss.backward()
            optimizer.step()
        validation = evaluate(model, validation_loader, device, loss_function)
        history.append({"epoch": epoch, **{key: value for key, value in validation.items() if key not in {"labels", "predictions"}}})
        if validation["macro_f1"] > best_score:
            best_score = validation["macro_f1"]
            best_state = {key: value.detach().cpu().clone() for key, value in model.state_dict().items()}

    if best_state is None:
        raise RuntimeError("No best GNN checkpoint was produced.")
    model.load_state_dict(best_state)
    test = evaluate(model, test_loader, device, loss_function)
    metrics = {
        "device": str(device),
        "cuda_available": torch.cuda.is_available(),
        "cuda_device": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
        "accuracy": test["accuracy"],
        "macro_f1": test["macro_f1"],
        "weighted_f1": test["weighted_f1"],
        "classification_report": classification_report(test["labels"], test["predictions"], labels=list(range(NUM_CLASSES)), target_names=CLASS_NAMES, output_dict=True, zero_division=0),
        "split_sizes": {"train": len(train_graphs), "validation": len(validation_graphs), "test": len(test_graphs)},
        "class_mapping": {name: index for index, name in enumerate(CLASS_NAMES)},
    }
    print(f"Device: {device}")
    print(f"Graphs: train={len(train_graphs)}, validation={len(validation_graphs)}, test={len(test_graphs)}")
    print(f"Accuracy: {test['accuracy']:.4f}")
    print(f"Macro F1: {test['macro_f1']:.4f}")
    print(f"Weighted F1: {test['weighted_f1']:.4f}")
    print(classification_report(test["labels"], test["predictions"], labels=list(range(NUM_CLASSES)), target_names=CLASS_NAMES, zero_division=0))

    torch.save({"model_state_dict": best_state, "node_features": train_graphs[0].num_node_features, "edge_features": train_graphs[0].edge_attr.shape[1], "class_names": CLASS_NAMES}, OUTPUT_DIR / "graphsage_multiclass.pt")
    torch.save({"node_mean": node_mean, "node_std": node_std, "edge_mean": edge_mean, "edge_std": edge_std}, OUTPUT_DIR / "feature_normalization.pt")
    pd.DataFrame(confusion_matrix(test["labels"], test["predictions"], labels=list(range(NUM_CLASSES))), index=CLASS_NAMES, columns=CLASS_NAMES).to_csv(OUTPUT_DIR / "confusion_matrix.csv")
    with (OUTPUT_DIR / "metrics.json").open("w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=2)
    with (OUTPUT_DIR / "training_history.json").open("w", encoding="utf-8") as file:
        json.dump(history, file, indent=2)


if __name__ == "__main__":
    main()