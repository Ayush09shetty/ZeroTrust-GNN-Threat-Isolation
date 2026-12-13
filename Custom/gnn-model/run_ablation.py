from __future__ import annotations

import json
import random
from copy import deepcopy
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from torch import nn
from torch.nn import functional as F
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader
from torch_geometric.nn import MessagePassing

BASE_DIR = Path(__file__).resolve().parent
GRAPH_FILE = BASE_DIR / "temporal_graphs" / "zaso_temporal_graphs.pt"
OUTPUT_DIR = BASE_DIR / "ablation_results"
SEED = 42
HIDDEN_DIM = 64
EPOCHS = 150
PATIENCE = 20
BATCH_SIZE = 16
CLASS_NAMES = ["BENIGN", "RECONNAISSANCE", "BRUTE_FORCE", "DOS", "WEB_ATTACK", "LATERAL_MOVEMENT"]
NUM_CLASSES = len(CLASS_NAMES)

VARIANTS = {
    "node_only": {
        "description": "9 node features with connectivity; edge features excluded",
        "node_indices": list(range(9)),
        "use_edge_features": False,
    },
    "edge_aware": {
        "description": "9 node features plus 23 edge features",
        "node_indices": list(range(9)),
        "use_edge_features": True,
    },
    "topology_only": {
        "description": "Structural degree features plus graph connectivity",
        "node_indices": [0, 1, 2],
        "use_edge_features": False,
    },
}


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def experiment_id(graph: Data) -> str:
    return str(graph.experiment_id)


def make_split(graphs: list[Data]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    from sklearn.model_selection import GroupShuffleSplit

    labels = np.array([int(graph.y.item()) for graph in graphs])
    groups = np.array([experiment_id(graph) for graph in graphs])
    class_ids = set(range(NUM_CLASSES))
    indices = np.arange(len(graphs))

    def choose(source, test_size, seed_offset, min_groups):
        best = None
        for attempt in range(1000):
            splitter = GroupShuffleSplit(1, test_size=test_size, random_state=SEED + seed_offset + attempt)
            left_relative, right_relative = next(splitter.split(source, labels[source], groups=groups[source]))
            left, right = source[left_relative], source[right_relative]
            right_counts = {
                class_id: len(set(groups[right][labels[right] == class_id]))
                for class_id in class_ids
            }
            missing = sum(count < min_groups for count in right_counts.values())
            missing += len(class_ids - set(labels[left]))
            score = missing * 1000 + abs(len(right) - len(source) * test_size)
            if best is None or score < best[0]:
                best = score, left, right
            if missing == 0:
                return left, right
        if best is None:
            raise RuntimeError("Unable to construct a complete-class experiment split.")
        return best[1], best[2]

    train, temporary = choose(indices, 0.40, 0, 2)
    validation, test = choose(temporary, 0.50, 1000, 1)
    groups = [set(groups[index]) for index in (train, validation, test)]
    if groups[0] & groups[1] or groups[0] & groups[2] or groups[1] & groups[2]:
        raise RuntimeError("Experiment leakage detected.")
    return train, validation, test


def prepare_graphs(graphs, node_indices, use_edge_features, node_stats=None, edge_stats=None):
    copied = deepcopy(graphs)
    if node_stats is None:
        node_values = torch.cat([graph.x[:, node_indices] for graph in copied])
        node_mean = node_values.mean(dim=0)
        node_std = node_values.std(dim=0).clamp_min(1e-6)
        if use_edge_features:
            edge_values = torch.cat([graph.edge_attr for graph in copied])
            edge_mean = edge_values.mean(dim=0)
            edge_std = edge_values.std(dim=0).clamp_min(1e-6)
        else:
            edge_mean = edge_std = None
    else:
        node_mean, node_std, edge_mean, edge_std = (*node_stats, *edge_stats) if edge_stats else (*node_stats, None, None)
    for graph in copied:
        graph.x = (graph.x[:, node_indices] - node_mean) / node_std
        if use_edge_features:
            graph.edge_attr = (graph.edge_attr - edge_mean) / edge_std
        else:
            graph.edge_attr = torch.zeros((graph.edge_attr.shape[0], 1), dtype=torch.float32)
    return copied, (node_mean, node_std), (edge_mean, edge_std)


class NodeConv(MessagePassing):
    def __init__(self, node_in: int, hidden: int):
        super().__init__(aggr="mean")
        self.update_network = nn.Sequential(nn.Linear(node_in + node_in, hidden), nn.ReLU(), nn.Linear(hidden, hidden))

    def forward(self, x, edge_index):
        return self.update_network(torch.cat([x, self.propagate(edge_index, x=x)], dim=1))

    def message(self, x_j):
        return x_j


class EdgeConv(MessagePassing):
    def __init__(self, node_in: int, edge_in: int, hidden: int):
        super().__init__(aggr="mean")
        self.message_net = nn.Sequential(nn.Linear(node_in * 2 + edge_in, hidden), nn.ReLU(), nn.Linear(hidden, hidden), nn.ReLU())
        self.update_net = nn.Sequential(nn.Linear(node_in + hidden, hidden), nn.ReLU(), nn.Linear(hidden, hidden))

    def forward(self, x, edge_index, edge_attr):
        return self.update_net(torch.cat([x, self.propagate(edge_index, x=x, edge_attr=edge_attr)], dim=1))

    def message(self, x_i, x_j, edge_attr):
        return self.message_net(torch.cat([x_i, x_j, edge_attr], dim=1))


class AblationModel(nn.Module):
    def __init__(self, node_dim: int, edge_dim: int, use_edge_features: bool):
        super().__init__()
        self.use_edge_features = use_edge_features
        self.input = nn.Linear(node_dim, HIDDEN_DIM)
        conv_class = EdgeConv if use_edge_features else NodeConv
        self.convs = nn.ModuleList([
            conv_class(HIDDEN_DIM, edge_dim, HIDDEN_DIM) if use_edge_features else conv_class(HIDDEN_DIM, HIDDEN_DIM)
            for _ in range(2)
        ])
        self.norms = nn.ModuleList([nn.LayerNorm(HIDDEN_DIM) for _ in range(2)])
        self.classifier = nn.Sequential(nn.Linear(HIDDEN_DIM, HIDDEN_DIM), nn.ReLU(), nn.Dropout(0.3), nn.Linear(HIDDEN_DIM, NUM_CLASSES))

    def forward(self, data):
        x = self.input(data.x.float())
        for conv, norm in zip(self.convs, self.norms):
            residual = x
            if self.use_edge_features:
                x = conv(x, data.edge_index, data.edge_attr.float())
            else:
                x = conv(x, data.edge_index)
            x = F.dropout(F.relu(norm(x)), p=0.3, training=self.training) + residual
        embeddings = []
        for graph_id in range(int(data.batch.max().item()) + 1):
            nodes = x[data.batch == graph_id]
            embeddings.append((nodes.mean(dim=0) + nodes.max(dim=0).values) / 2)
        return self.classifier(torch.stack(embeddings))


def evaluate(model, loader, device, criterion):
    model.eval()
    true, predicted = [], []
    with torch.no_grad():
        for batch in loader:
            batch = batch.to(device)
            logits = model(batch)
            criterion(logits, batch.y.view(-1))
            true.extend(batch.y.view(-1).cpu().tolist())
            predicted.extend(logits.argmax(dim=1).cpu().tolist())
    return {
        "accuracy": accuracy_score(true, predicted),
        "macro_f1": f1_score(true, predicted, labels=list(range(NUM_CLASSES)), average="macro", zero_division=0),
        "weighted_f1": f1_score(true, predicted, labels=list(range(NUM_CLASSES)), average="weighted", zero_division=0),
        "true": true,
        "predicted": predicted,
    }


def train_variant(name, config, raw_train, raw_validation, raw_test, device):
    train, node_stats, edge_stats = prepare_graphs(raw_train, config["node_indices"], config["use_edge_features"])
    validation, _, _ = prepare_graphs(raw_validation, config["node_indices"], config["use_edge_features"], node_stats, edge_stats)
    test, _, _ = prepare_graphs(raw_test, config["node_indices"], config["use_edge_features"], node_stats, edge_stats)
    train_loader = DataLoader(train, batch_size=BATCH_SIZE, shuffle=True)
    validation_loader = DataLoader(validation, batch_size=BATCH_SIZE)
    test_loader = DataLoader(test, batch_size=BATCH_SIZE)
    counts = np.bincount([int(graph.y.item()) for graph in train], minlength=NUM_CLASSES)
    weights = torch.tensor([len(train) / (NUM_CLASSES * count) if count else 0 for count in counts], dtype=torch.float32, device=device)
    criterion = nn.CrossEntropyLoss(weight=weights)
    model = AblationModel(train[0].x.shape[1], train[0].edge_attr.shape[1], config["use_edge_features"]).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=0.001, weight_decay=1e-4)
    best_f1, best_state, best_epoch, patience = -1.0, None, 0, 0
    for epoch in range(1, EPOCHS + 1):
        model.train()
        for batch in train_loader:
            batch = batch.to(device)
            optimizer.zero_grad(set_to_none=True)
            loss = criterion(model(batch), batch.y.view(-1))
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            optimizer.step()
        validation_metrics = evaluate(model, validation_loader, device, criterion)
        if validation_metrics["macro_f1"] > best_f1:
            best_f1 = validation_metrics["macro_f1"]
            best_state = {key: value.detach().cpu().clone() for key, value in model.state_dict().items()}
            best_epoch = epoch
            patience = 0
        else:
            patience += 1
        if patience >= PATIENCE:
            break
    model.load_state_dict(best_state)
    result = evaluate(model, test_loader, device, criterion)
    variant_dir = OUTPUT_DIR / name
    variant_dir.mkdir(parents=True, exist_ok=True)
    torch.save({"model_state_dict": best_state, "variant": name}, variant_dir / "model.pt")
    pd.DataFrame(confusion_matrix(result["true"], result["predicted"], labels=list(range(NUM_CLASSES))), index=CLASS_NAMES, columns=CLASS_NAMES).to_csv(variant_dir / "confusion_matrix.csv")
    report = classification_report(result["true"], result["predicted"], labels=list(range(NUM_CLASSES)), target_names=CLASS_NAMES, output_dict=True, zero_division=0)
    metrics = {"variant": name, "description": config["description"], "node_features": len(config["node_indices"]), "edge_features": 23 if config["use_edge_features"] else 0, "best_epoch": best_epoch, "best_validation_macro_f1": best_f1, "test_accuracy": result["accuracy"], "test_macro_f1": result["macro_f1"], "test_weighted_f1": result["weighted_f1"], "classification_report": report}
    (variant_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def main() -> None:
    set_seed(SEED)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    graphs = torch.load(GRAPH_FILE, map_location="cpu", weights_only=False)
    train_indices, validation_indices, test_indices = make_split(graphs)
    train = [graphs[index] for index in train_indices]
    validation = [graphs[index] for index in validation_indices]
    test = [graphs[index] for index in test_indices]
    split_metadata = {"train_experiments": sorted({experiment_id(graph) for graph in train}), "validation_experiments": sorted({experiment_id(graph) for graph in validation}), "test_experiments": sorted({experiment_id(graph) for graph in test}), "device": str(device)}
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / "split.json").write_text(json.dumps(split_metadata, indent=2), encoding="utf-8")
    results = []
    for name, config in VARIANTS.items():
        set_seed(SEED)
        print(f"Training {name} on {device}...")
        results.append(train_variant(name, config, train, validation, test, device))
    comparison = pd.DataFrame([{key: result[key] for key in ("variant", "description", "node_features", "edge_features", "best_epoch", "best_validation_macro_f1", "test_accuracy", "test_macro_f1", "test_weighted_f1")} for result in results])
    comparison.to_csv(OUTPUT_DIR / "comparison.csv", index=False)
    print("\nAblation comparison:")
    print(comparison.to_string(index=False))


if __name__ == "__main__":
    main()