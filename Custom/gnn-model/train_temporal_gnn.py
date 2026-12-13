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
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader
from torch_geometric.nn import MessagePassing

BASE_DIR = Path(__file__).resolve().parent
GRAPH_DIR = Path(os.environ.get("ZASO_GRAPH_DIR", BASE_DIR / "temporal_graphs"))
GRAPH_FILE = GRAPH_DIR / "zaso_temporal_graphs.pt"
METADATA_FILE = GRAPH_DIR / "metadata.json"
OUTPUT_DIR = Path(os.environ.get("ZASO_RESULT_DIR", BASE_DIR / "temporal_gnn_results"))

SEED = 42
HIDDEN_DIM = 64
NUM_LAYERS = 2
DROPOUT = 0.30
LEARNING_RATE = 0.001
WEIGHT_DECAY = 1e-4
EPOCHS = 150
PATIENCE = 20
BATCH_SIZE = 16

CLASS_NAMES = [
    "BENIGN",
    "RECONNAISSANCE",
    "BRUTE_FORCE",
    "DOS",
    "WEB_ATTACK",
    "LATERAL_MOVEMENT",
]
NUM_CLASSES = len(CLASS_NAMES)


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def get_experiment_id(graph: Data) -> str:
    value = getattr(graph, "experiment_id", None)
    if value is None:
        raise RuntimeError("Temporal graph is missing experiment_id.")
    return str(value)


def split_indices(graphs: list[Data]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Split whole experiments, never individual temporal windows."""
    from sklearn.model_selection import GroupShuffleSplit

    labels = np.array([int(graph.y.item()) for graph in graphs])
    groups = np.array([get_experiment_id(graph) for graph in graphs])
    indices = np.arange(len(graphs))
    class_ids = set(range(NUM_CLASSES))

    def choose(source: np.ndarray, test_size: float, seed_offset: int, min_groups: int):
        best = None
        for attempt in range(1000):
            splitter = GroupShuffleSplit(
                n_splits=1,
                test_size=test_size,
                random_state=SEED + seed_offset + attempt,
            )
            left_relative, right_relative = next(
                splitter.split(source, labels[source], groups=groups[source])
            )
            left = source[left_relative]
            right = source[right_relative]
            right_counts = {
                class_id: len(set(groups[right][labels[right] == class_id]))
                for class_id in class_ids
            }
            missing = sum(count < min_groups for count in right_counts.values())
            missing += len(class_ids - set(labels[left]))
            score = missing * 1000 + abs(len(right) - len(source) * test_size)
            if best is None or score < best[0]:
                best = (score, left, right)
            if missing == 0:
                return left, right
        if best is None:
            raise RuntimeError("Unable to create an experiment-level split.")
        raise RuntimeError("Cannot produce a split with every class represented in each partition; collect more independent experiments")

    # Keep enough experiment groups in the temporary pool to place every
    # class in both validation and test partitions.
    train, temporary = choose(indices, 0.40, 0, 2)
    validation, test = choose(temporary, 0.50, 1000, 1)

    train_groups = set(groups[train])
    validation_groups = set(groups[validation])
    test_groups = set(groups[test])
    if train_groups & validation_groups or train_groups & test_groups or validation_groups & test_groups:
        raise RuntimeError("Experiment leakage detected.")
    return train, validation, test


def normalize_graphs(graphs: list[Data], node_mean=None, node_std=None, edge_mean=None, edge_std=None):
    if node_mean is None:
        node_values = torch.cat([graph.x for graph in graphs], dim=0)
        edge_values = torch.cat([graph.edge_attr for graph in graphs], dim=0)
        node_mean = node_values.mean(dim=0)
        node_std = node_values.std(dim=0, unbiased=False).clamp_min(1e-6)
        edge_mean = edge_values.mean(dim=0)
        edge_std = edge_values.std(dim=0, unbiased=False).clamp_min(1e-6)
    for graph in graphs:
        graph.x = (graph.x - node_mean) / node_std
        graph.edge_attr = (graph.edge_attr - edge_mean) / edge_std
    return node_mean, node_std, edge_mean, edge_std


class EdgeAwareConv(MessagePassing):
    def __init__(self, node_in: int, edge_in: int, hidden_dim: int):
        super().__init__(aggr="mean")
        self.message_network = nn.Sequential(
            nn.Linear(node_in * 2 + edge_in, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
            nn.ReLU(),
        )
        self.update_network = nn.Sequential(
            nn.Linear(node_in + hidden_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
        )

    def forward(self, x, edge_index, edge_attr):
        aggregated = self.propagate(edge_index, x=x, edge_attr=edge_attr)
        return self.update_network(torch.cat([x, aggregated], dim=1))

    def message(self, x_i, x_j, edge_attr):
        return self.message_network(torch.cat([x_i, x_j, edge_attr], dim=1))


class TemporalGNN(nn.Module):
    def __init__(self, node_dim: int, edge_dim: int):
        super().__init__()
        self.input_projection = nn.Linear(node_dim, HIDDEN_DIM)
        self.convs = nn.ModuleList(
            [EdgeAwareConv(HIDDEN_DIM, edge_dim, HIDDEN_DIM) for _ in range(NUM_LAYERS)]
        )
        self.norms = nn.ModuleList([nn.LayerNorm(HIDDEN_DIM) for _ in range(NUM_LAYERS)])
        self.classifier = nn.Sequential(
            nn.Linear(HIDDEN_DIM, HIDDEN_DIM),
            nn.ReLU(),
            nn.Dropout(DROPOUT),
            nn.Linear(HIDDEN_DIM, NUM_CLASSES),
        )

    def forward(self, data):
        x = self.input_projection(data.x.float())
        for conv, norm in zip(self.convs, self.norms):
            residual = x
            x = F.relu(norm(conv(x, data.edge_index, data.edge_attr.float())))
            x = F.dropout(x, p=DROPOUT, training=self.training)
            x = x + residual

        graph_count = int(data.batch.max().item()) + 1
        embeddings = []
        for graph_id in range(graph_count):
            graph_nodes = x[data.batch == graph_id]
            embeddings.append((graph_nodes.mean(dim=0) + graph_nodes.max(dim=0).values) / 2)
        return self.classifier(torch.stack(embeddings))


def evaluate(model, loader, device, criterion):
    model.eval()
    y_true, y_pred, losses = [], [], []
    experiment_ids, window_ids = [], []
    with torch.no_grad():
        for batch in loader:
            batch = batch.to(device)
            logits = model(batch)
            losses.append(float(criterion(logits, batch.y.view(-1)).item()))
            y_true.extend(batch.y.view(-1).cpu().tolist())
            y_pred.extend(logits.argmax(dim=1).cpu().tolist())
            experiment_ids.extend(batch.experiment_id)
            window_ids.extend(batch.window_id.cpu().tolist())
    return {
        "loss": float(np.mean(losses)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, labels=list(range(NUM_CLASSES)), average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, labels=list(range(NUM_CLASSES)), average="weighted", zero_division=0)),
        "y_true": y_true,
        "y_pred": y_pred,
        "experiment_ids": experiment_ids,
        "window_ids": window_ids,
    }


def main() -> None:
    set_seed(SEED)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print("=" * 70)
    print("ZASO TEMPORAL GNN TRAINING")
    print("=" * 70)
    print(f"Device: {device}")
    if torch.cuda.is_available():
        print(f"GPU: {torch.cuda.get_device_name(0)}")

    if not GRAPH_FILE.exists() or not METADATA_FILE.exists():
        raise FileNotFoundError("Run build_temporal_graphs.py before training.")
    graphs: list[Data] = torch.load(GRAPH_FILE, map_location="cpu", weights_only=False)
    with METADATA_FILE.open("r", encoding="utf-8") as file:
        metadata = json.load(file)
    print(f"Loaded graphs: {len(graphs)}")
    print(f"Metadata graphs: {metadata.get('num_graphs')}")

    train_indices, validation_indices, test_indices = split_indices(graphs)
    train_graphs = [graphs[index] for index in train_indices]
    validation_graphs = [graphs[index] for index in validation_indices]
    test_graphs = [graphs[index] for index in test_indices]
    node_mean, node_std, edge_mean, edge_std = normalize_graphs(train_graphs)
    normalize_graphs(validation_graphs, node_mean, node_std, edge_mean, edge_std)
    normalize_graphs(test_graphs, node_mean, node_std, edge_mean, edge_std)
    torch.save({"node_mean": node_mean, "node_std": node_std, "edge_mean": edge_mean, "edge_std": edge_std}, OUTPUT_DIR / "feature_normalization.pt")
    with (OUTPUT_DIR / "split.json").open("w", encoding="utf-8") as file:
        json.dump({name: sorted({get_experiment_id(g) for g in subset}) for name, subset in (("train", train_graphs), ("validation", validation_graphs), ("test", test_graphs))}, file, indent=2)

    print(f"Train: {len(train_graphs)} graphs / {len(set(get_experiment_id(g) for g in train_graphs))} experiments")
    print(f"Validation: {len(validation_graphs)} graphs / {len(set(get_experiment_id(g) for g in validation_graphs))} experiments")
    print(f"Test: {len(test_graphs)} graphs / {len(set(get_experiment_id(g) for g in test_graphs))} experiments")
    print("Leakage check: PASSED")

    train_loader = DataLoader(train_graphs, batch_size=BATCH_SIZE, shuffle=True)
    validation_loader = DataLoader(validation_graphs, batch_size=BATCH_SIZE)
    test_loader = DataLoader(test_graphs, batch_size=BATCH_SIZE)
    node_dim = train_graphs[0].x.shape[1]
    edge_dim = train_graphs[0].edge_attr.shape[1]

    train_counts = np.bincount([int(graph.y.item()) for graph in train_graphs], minlength=NUM_CLASSES)
    class_weights = torch.tensor(
        [len(train_graphs) / (NUM_CLASSES * count) if count else 0 for count in train_counts],
        dtype=torch.float32,
        device=device,
    )
    criterion = nn.CrossEntropyLoss(weight=class_weights)
    model = TemporalGNN(node_dim, edge_dim).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=LEARNING_RATE, weight_decay=WEIGHT_DECAY)

    best_f1 = -1.0
    best_epoch = 0
    patience_counter = 0
    history = []
    best_path = OUTPUT_DIR / "temporal_gnn_best.pt"
    for epoch in range(1, EPOCHS + 1):
        model.train()
        losses = []
        for batch in train_loader:
            batch = batch.to(device)
            optimizer.zero_grad(set_to_none=True)
            loss = criterion(model(batch), batch.y.view(-1))
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=5.0)
            optimizer.step()
            losses.append(float(loss.item()))
        validation = evaluate(model, validation_loader, device, criterion)
        row = {
            "epoch": epoch,
            "train_loss": float(np.mean(losses)),
            "val_loss": validation["loss"],
            "val_accuracy": validation["accuracy"],
            "val_macro_f1": validation["macro_f1"],
            "val_weighted_f1": validation["weighted_f1"],
        }
        history.append(row)
        print(
            f"Epoch {epoch:03d} | Train Loss {row['train_loss']:.4f} | "
            f"Val Loss {row['val_loss']:.4f} | Val Acc {row['val_accuracy']:.4f} | "
            f"Val Macro F1 {row['val_macro_f1']:.4f}"
        )
        if validation["macro_f1"] > best_f1:
            best_f1 = validation["macro_f1"]
            best_epoch = epoch
            patience_counter = 0
            torch.save(
                {
                    "model_state_dict": model.state_dict(),
                    "node_dim": node_dim,
                    "edge_dim": edge_dim,
                    "class_names": CLASS_NAMES,
                },
                best_path,
            )
        else:
            patience_counter += 1
        if patience_counter >= PATIENCE:
            print(f"Early stopping at epoch {epoch}.")
            break

    checkpoint = torch.load(best_path, map_location=device, weights_only=False)
    model.load_state_dict(checkpoint["model_state_dict"])
    test = evaluate(model, test_loader, device, criterion)
    report = classification_report(
        test["y_true"], test["y_pred"], labels=list(range(NUM_CLASSES)),
        target_names=CLASS_NAMES, output_dict=True, zero_division=0,
    )
    metrics = {
        "model": "EdgeAwareTemporalGNN",
        "device": str(device),
        "cuda_available": torch.cuda.is_available(),
        "cuda_device": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
        "dataset": {"graphs": len(graphs), "experiments": len(set(get_experiment_id(g) for g in graphs)), "node_features": node_dim, "edge_features": edge_dim},
        "split": {"train_graphs": len(train_graphs), "validation_graphs": len(validation_graphs), "test_graphs": len(test_graphs), "train_experiments": len(set(get_experiment_id(g) for g in train_graphs)), "validation_experiments": len(set(get_experiment_id(g) for g in validation_graphs)), "test_experiments": len(set(get_experiment_id(g) for g in test_graphs))},
        "training": {"best_epoch": best_epoch, "best_validation_macro_f1": best_f1, "epochs_requested": EPOCHS, "patience": PATIENCE, "batch_size": BATCH_SIZE},
        "test": {"accuracy": test["accuracy"], "macro_f1": test["macro_f1"], "weighted_f1": test["weighted_f1"]},
        "per_class": report,
        "confusion_matrix": confusion_matrix(test["y_true"], test["y_pred"], labels=list(range(NUM_CLASSES))).tolist(),
    }
    predictions = pd.DataFrame({"experiment_id": test["experiment_ids"], "window_id": test["window_ids"], "actual": [CLASS_NAMES[value] for value in test["y_true"]], "predicted": [CLASS_NAMES[value] for value in test["y_pred"]]})
    predictions["correct"] = predictions["actual"] == predictions["predicted"]
    predictions.to_csv(OUTPUT_DIR / "test_predictions.csv", index=False)
    pd.DataFrame(metrics["confusion_matrix"], index=CLASS_NAMES, columns=CLASS_NAMES).to_csv(OUTPUT_DIR / "confusion_matrix.csv")
    with (OUTPUT_DIR / "metrics.json").open("w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=2)
    with (OUTPUT_DIR / "training_history.json").open("w", encoding="utf-8") as file:
        json.dump(history, file, indent=2)

    print("=" * 70)
    print("FINAL TEST EVALUATION")
    print("=" * 70)
    print(f"Best validation Macro F1: {best_f1:.4f} at epoch {best_epoch}")
    print(f"Test Accuracy: {test['accuracy']:.4f}")
    print(f"Test Macro F1: {test['macro_f1']:.4f}")
    print(f"Test Weighted F1: {test['weighted_f1']:.4f}")
    print(classification_report(test["y_true"], test["y_pred"], labels=list(range(NUM_CLASSES)), target_names=CLASS_NAMES, zero_division=0))
    print(f"Results saved to: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()