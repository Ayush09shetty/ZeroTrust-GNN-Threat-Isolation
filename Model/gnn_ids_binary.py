import argparse
import json
import os
import random
import warnings
from dataclasses import dataclass
from typing import Dict, List, Tuple

import joblib
import matplotlib.pyplot as plt
import networkx as nx
import numpy as np
import pandas as pd
import seaborn as sns
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.amp import GradScaler, autocast
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_class_weight
from torch_geometric.data import Data
from torch_geometric.nn import SAGEConv


SEED = 42


@dataclass
class GraphBuildOutput:
    data: Data
    scaler: StandardScaler
    edge_feature_names: List[str]


class GraphSAGEEdgeClassifier(nn.Module):
    def __init__(self, node_input_dim: int, edge_feature_dim: int, hidden_dim: int = 128, embed_dim: int = 128):
        super().__init__()
        self.conv1 = SAGEConv(node_input_dim, hidden_dim)
        self.conv2 = SAGEConv(hidden_dim, hidden_dim)
        self.conv3 = SAGEConv(hidden_dim, embed_dim)

        mlp_input_dim = embed_dim * 2 + edge_feature_dim
        self.edge_classifier = nn.Sequential(
            nn.Linear(mlp_input_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(p=0.2),
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(p=0.2),
            nn.Linear(hidden_dim // 2, 2),
        )

    def encode_nodes(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        h = self.conv1(x, edge_index)
        h = F.relu(h)
        h = F.dropout(h, p=0.2, training=self.training)

        h = self.conv2(h, edge_index)
        h = F.relu(h)
        h = F.dropout(h, p=0.2, training=self.training)

        h = self.conv3(h, edge_index)
        return h

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        edge_attr: torch.Tensor,
        edge_ids: torch.Tensor,
    ) -> torch.Tensor:
        node_embeddings = self.encode_nodes(x, edge_index)
        src_nodes = edge_index[0, edge_ids]
        dst_nodes = edge_index[1, edge_ids]

        edge_inputs = torch.cat(
            [node_embeddings[src_nodes], edge_attr[edge_ids], node_embeddings[dst_nodes]],
            dim=1,
        )
        return self.edge_classifier(edge_inputs)


def set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def load_dataset(dataset_dir: str) -> pd.DataFrame:
    csv_files = [
        os.path.join(dataset_dir, file_name)
        for file_name in os.listdir(dataset_dir)
        if file_name.lower().endswith(".csv")
    ]

    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in: {dataset_dir}")

    def _read_csv_robust(csv_path: str) -> pd.DataFrame:
        encodings_to_try = ["utf-8", "utf-8-sig", "cp1252", "latin1"]
        last_error = None

        for enc in encodings_to_try:
            try:
                return pd.read_csv(csv_path, low_memory=False, encoding=enc)
            except UnicodeDecodeError as exc:
                last_error = exc

        raise RuntimeError(
            f"Failed to decode {os.path.basename(csv_path)} with encodings {encodings_to_try}. "
            f"Last decode error: {last_error}"
        )

    frames = []
    for csv_file in sorted(csv_files):
        print(f"Loading: {os.path.basename(csv_file)}")
        frame = _read_csv_robust(csv_file)

        if frame.shape[1] <= 1:
            warnings.warn(
                f"{os.path.basename(csv_file)} parsed as a single-column CSV. "
                "Check delimiter/file format if this is unexpected.",
                RuntimeWarning,
            )

        frames.append(frame)

    dataset = pd.concat(frames, ignore_index=True)
    print(f"Loaded dataset shape: {dataset.shape}")
    return dataset


def clean_data(df: pd.DataFrame) -> pd.DataFrame:
    data = df.copy()

    data.columns = data.columns.str.strip()

    data.replace([np.inf, -np.inf], np.nan, inplace=True)

    keep_non_numeric = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label"}
    for col in data.columns:
        if col not in keep_non_numeric:
            data[col] = pd.to_numeric(data[col], errors="coerce")

    data.dropna(inplace=True)
    data.reset_index(drop=True, inplace=True)

    print(f"Cleaned dataset shape: {data.shape}")
    return data


def encode_labels(df: pd.DataFrame) -> pd.DataFrame:
    data = df.copy()
    if "Label" not in data.columns:
        raise KeyError("Column 'Label' not found after loading data.")

    data["Label"] = data["Label"].astype(str).str.strip()
    data["BinaryLabel"] = (data["Label"].str.upper() != "BENIGN").astype(int)

    benign = int((data["BinaryLabel"] == 0).sum())
    malicious = int((data["BinaryLabel"] == 1).sum())
    print(f"Label distribution -> BENIGN(0): {benign}, MALICIOUS(1): {malicious}")

    return data


def _create_edge_splits(labels: np.ndarray, seed: int = SEED) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    all_indices = np.arange(labels.shape[0])

    train_idx, temp_idx = train_test_split(
        all_indices,
        test_size=0.3,
        random_state=seed,
        stratify=labels,
    )

    val_idx, test_idx = train_test_split(
        temp_idx,
        test_size=0.5,
        random_state=seed,
        stratify=labels[temp_idx],
    )

    return train_idx, val_idx, test_idx


def build_graph(df: pd.DataFrame, seed: int = SEED) -> GraphBuildOutput:
    required_cols = {"Source IP", "Destination IP", "BinaryLabel"}
    missing = required_cols - set(df.columns)
    if missing:
        raise KeyError(f"Missing required columns for graph construction: {missing}")

    data = df.copy()

    train_idx, val_idx, test_idx = _create_edge_splits(data["BinaryLabel"].values, seed=seed)

    ip_values = pd.concat([data["Source IP"], data["Destination IP"]], axis=0).astype(str)
    unique_ips = sorted(ip_values.unique())
    ip_to_node = {ip: idx for idx, ip in enumerate(unique_ips)}

    src_nodes = data["Source IP"].astype(str).map(ip_to_node).to_numpy(dtype=np.int64)
    dst_nodes = data["Destination IP"].astype(str).map(ip_to_node).to_numpy(dtype=np.int64)
    edge_index_np = np.vstack([src_nodes, dst_nodes])

    drop_columns = ["Flow ID", "Timestamp", "Label", "BinaryLabel", "Source IP", "Destination IP"]
    edge_feature_cols = [col for col in data.columns if col not in drop_columns]

    edge_features_raw = data[edge_feature_cols].to_numpy(dtype=np.float32)

    scaler = StandardScaler()
    scaler.fit(edge_features_raw[train_idx])
    edge_features_scaled = scaler.transform(edge_features_raw).astype(np.float32)

    edge_labels = data["BinaryLabel"].to_numpy(dtype=np.int64)

    edge_index = torch.tensor(edge_index_np, dtype=torch.long)
    edge_attr = torch.tensor(edge_features_scaled, dtype=torch.float)
    y = torch.tensor(edge_labels, dtype=torch.long)

    num_nodes = len(unique_ips)
    num_edge_features = edge_attr.shape[1]

    # Aggregate mean incident edge features into each node feature vector.
    x_sum = torch.zeros((num_nodes, num_edge_features), dtype=torch.float)
    x_count = torch.zeros((num_nodes, 1), dtype=torch.float)

    src_idx = edge_index[0]
    dst_idx = edge_index[1]

    x_sum.index_add_(0, src_idx, edge_attr)
    x_sum.index_add_(0, dst_idx, edge_attr)

    one_counts = torch.ones((edge_attr.shape[0], 1), dtype=torch.float)
    x_count.index_add_(0, src_idx, one_counts)
    x_count.index_add_(0, dst_idx, one_counts)

    x = x_sum / x_count.clamp(min=1.0)

    train_mask = torch.zeros(y.size(0), dtype=torch.bool)
    val_mask = torch.zeros(y.size(0), dtype=torch.bool)
    test_mask = torch.zeros(y.size(0), dtype=torch.bool)

    train_mask[torch.tensor(train_idx, dtype=torch.long)] = True
    val_mask[torch.tensor(val_idx, dtype=torch.long)] = True
    test_mask[torch.tensor(test_idx, dtype=torch.long)] = True

    pyg_data = Data(
        x=x,
        edge_index=edge_index,
        edge_attr=edge_attr,
        y=y,
        train_mask=train_mask,
        val_mask=val_mask,
        test_mask=test_mask,
    )

    # Lightweight graph object for sanity checks and possible diagnostics.
    nx_graph = nx.Graph()
    nx_graph.add_edges_from(edge_index_np.T.tolist())
    print(
        "Graph stats -> "
        f"nodes: {nx_graph.number_of_nodes()}, "
        f"edges: {edge_index_np.shape[1]}, "
        f"edge_features: {num_edge_features}"
    )

    return GraphBuildOutput(data=pyg_data, scaler=scaler, edge_feature_names=edge_feature_cols)


def create_model(node_input_dim: int, edge_feature_dim: int, hidden_dim: int = 64, embed_dim: int = 64) -> GraphSAGEEdgeClassifier:
    """Create GraphSAGE edge classifier.
    
    Args:
        node_input_dim: Dimension of node features.
        edge_feature_dim: Dimension of edge features.
        hidden_dim: Hidden layer dimension (default 64 for 4GB GPUs).
        embed_dim: Final embedding dimension.
    """
    return GraphSAGEEdgeClassifier(
        node_input_dim=node_input_dim,
        edge_feature_dim=edge_feature_dim,
        hidden_dim=hidden_dim,
        embed_dim=embed_dim,
    )


def _metrics_from_predictions(y_true: np.ndarray, y_prob: np.ndarray, y_pred: np.ndarray) -> Dict[str, float]:
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)

    if len(np.unique(y_true)) == 1:
        roc_auc = float("nan")
    else:
        roc_auc = roc_auc_score(y_true, y_prob)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "accuracy": float(acc),
        "precision": float(prec),
        "recall": float(rec),
        "f1_score": float(f1),
        "roc_auc": float(roc_auc) if not np.isnan(roc_auc) else None,
        "false_negative_rate": float(fnr),
    }


def _get_edge_ids(mask: torch.Tensor, device: torch.device) -> torch.Tensor:
    return torch.where(mask)[0].to(device)


def _predict_for_edges(
    model: nn.Module,
    data: Data,
    edge_ids: torch.Tensor,
) -> Tuple[torch.Tensor, torch.Tensor]:
    logits = model(data.x, data.edge_index, data.edge_attr, edge_ids)
    probs = torch.softmax(logits, dim=1)[:, 1]
    preds = torch.argmax(logits, dim=1)
    return probs, preds


def train_model(
    model: nn.Module,
    data: Data,
    device: torch.device,
    epochs: int = 120,
    learning_rate: float = 0.001,
    use_mixed_precision: bool = False,
    batch_size: int = 8192,
) -> Tuple[nn.Module, Dict[str, List[float]]]:
    """Train GraphSAGE model with mini-batch support for small GPUs.
    
    Args:
        model: GraphSAGE edge classifier model.
        data: PyGeometric Data object with edges and features.
        device: torch device (cuda or cpu).
        epochs: Number of training epochs.
        learning_rate: Adam learning rate.
        use_mixed_precision: Enable AMP for faster training.
        batch_size: Number of edges per mini-batch (default 8192 for 4GB GPUs).
    """
    model = model.to(device)
    data = data.to(device)

    train_ids = _get_edge_ids(data.train_mask, device)
    val_ids = _get_edge_ids(data.val_mask, device)

    train_labels_np = data.y[train_ids].detach().cpu().numpy()
    class_weights = compute_class_weight(
        class_weight="balanced",
        classes=np.array([0, 1]),
        y=train_labels_np,
    )
    class_weights_tensor = torch.tensor(class_weights, dtype=torch.float, device=device)

    criterion = nn.CrossEntropyLoss(weight=class_weights_tensor)
    optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate)
    scaler = GradScaler("cuda", enabled=use_mixed_precision)

    history = {
        "train_loss": [],
        "val_loss": [],
        "val_accuracy": [],
        "val_precision": [],
        "val_recall": [],
        "val_f1_score": [],
        "val_roc_auc": [],
        "val_false_negative_rate": [],
    }

    best_state_dict = None
    best_val_f1 = -1.0

    for epoch in range(1, epochs + 1):
        model.train()
        optimizer.zero_grad()

        epoch_loss = 0.0
        num_batches = 0

        # Mini-batch training: process edges in chunks to fit in GPU memory
        for start_idx in range(0, len(train_ids), batch_size):
            end_idx = min(start_idx + batch_size, len(train_ids))
            batch_edge_ids = train_ids[start_idx:end_idx]

            with autocast(device_type=device.type, enabled=use_mixed_precision):
                batch_logits = model(data.x, data.edge_index, data.edge_attr, batch_edge_ids)
                batch_loss = criterion(batch_logits, data.y[batch_edge_ids]) / max(1, len(train_ids) // batch_size)

            scaler.scale(batch_loss).backward()
            epoch_loss += batch_loss.item() * max(1, len(train_ids) // batch_size)
            num_batches += 1

        scaler.step(optimizer)
        scaler.update()

        train_loss = epoch_loss

        model.eval()
        with torch.no_grad():
            # Validation: full batch (no memory constraint at eval time)
            with autocast(device_type=device.type, enabled=use_mixed_precision):
                val_logits = model(data.x, data.edge_index, data.edge_attr, val_ids)
                val_loss = criterion(val_logits, data.y[val_ids])
            val_probs = torch.softmax(val_logits, dim=1)[:, 1]
            val_preds = torch.argmax(val_logits, dim=1)

            y_true = data.y[val_ids].detach().cpu().numpy()
            y_prob = val_probs.detach().cpu().numpy()
            y_pred = val_preds.detach().cpu().numpy()
            val_metrics = _metrics_from_predictions(y_true, y_prob, y_pred)

        history["train_loss"].append(float(train_loss))
        history["val_loss"].append(float(val_loss.item()))
        history["val_accuracy"].append(val_metrics["accuracy"])
        history["val_precision"].append(val_metrics["precision"])
        history["val_recall"].append(val_metrics["recall"])
        history["val_f1_score"].append(val_metrics["f1_score"])
        history["val_roc_auc"].append(val_metrics["roc_auc"])
        history["val_false_negative_rate"].append(val_metrics["false_negative_rate"])

        if val_metrics["f1_score"] > best_val_f1:
            best_val_f1 = val_metrics["f1_score"]
            best_state_dict = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

        if epoch % 10 == 0 or epoch == 1 or epoch == epochs:
            print(
                f"Epoch {epoch:03d}/{epochs} | "
                f"Train Loss: {train_loss:.4f} | "
                f"Val Loss: {val_loss.item():.4f} | "
                f"Val F1: {val_metrics['f1_score']:.4f} | "
                f"Batches: {num_batches}"
            )

        # Clear cache to avoid memory fragmentation
        if device.type == "cuda":
            torch.cuda.empty_cache()

    if best_state_dict is not None:
        model.load_state_dict(best_state_dict)

    return model, history


def evaluate_model(model: nn.Module, data: Data, device: torch.device) -> Dict[str, Dict[str, float]]:
    model.eval()
    data = data.to(device)

    split_masks = {
        "train": data.train_mask,
        "validation": data.val_mask,
        "test": data.test_mask,
    }

    metrics = {}
    with torch.no_grad():
        for split_name, mask in split_masks.items():
            edge_ids = _get_edge_ids(mask, device)
            with autocast(device_type=device.type, enabled=(device.type == "cuda")):
                probs, preds = _predict_for_edges(model, data, edge_ids)

            y_true = data.y[edge_ids].detach().cpu().numpy()
            y_prob = probs.detach().cpu().numpy()
            y_pred = preds.detach().cpu().numpy()

            metrics[split_name] = _metrics_from_predictions(y_true, y_prob, y_pred)

    return metrics


def plot_training_history(history: Dict[str, List[float]], output_dir: str) -> None:
    plt.figure(figsize=(10, 5))
    sns.lineplot(x=np.arange(1, len(history["train_loss"]) + 1), y=history["train_loss"], label="Train Loss")
    sns.lineplot(x=np.arange(1, len(history["val_loss"]) + 1), y=history["val_loss"], label="Val Loss")
    plt.xlabel("Epoch")
    plt.ylabel("Loss")
    plt.title("Training and Validation Loss")
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "loss_curve.png"), dpi=150)
    plt.close()


def main(args: argparse.Namespace) -> None:
    set_seed(SEED)

    if torch.cuda.is_available():
        torch.backends.cudnn.benchmark = True
        torch.set_float32_matmul_precision("high")

    raw_df = load_dataset(args.dataset_dir)
    clean_df = clean_data(raw_df)
    encoded_df = encode_labels(clean_df)

    graph_output = build_graph(encoded_df, seed=SEED)
    data = graph_output.data

    model = create_model(node_input_dim=data.x.shape[1], edge_feature_dim=data.edge_attr.shape[1])

    if args.device == "auto":
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    else:
        device = torch.device(args.device)

    if device.type == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA was requested but is not available. Check PyTorch CUDA install and GPU drivers.")

    print(f"Using device: {device}")
    if device.type == "cuda":
        print(f"GPU: {torch.cuda.get_device_name(0)}")

    use_mixed_precision = bool(args.mixed_precision and device.type == "cuda")
    print(f"Mixed precision: {use_mixed_precision}")

    model, history = train_model(
        model=model,
        data=data,
        device=device,
        epochs=args.epochs,
        learning_rate=args.learning_rate,
        use_mixed_precision=use_mixed_precision,
        batch_size=8192,
    )

    metrics = evaluate_model(model=model, data=data, device=device)

    os.makedirs(args.output_dir, exist_ok=True)

    model_path = os.path.join(args.output_dir, "graphsage_binary_model.pt")
    scaler_path = os.path.join(args.output_dir, "feature_scaler.pkl")
    metrics_path = os.path.join(args.output_dir, "metrics.json")
    history_path = os.path.join(args.output_dir, "training_history.json")

    torch.save(model.state_dict(), model_path)
    joblib.dump(graph_output.scaler, scaler_path)

    with open(metrics_path, "w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=2)

    with open(history_path, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=2)

    plot_training_history(history, args.output_dir)

    print("Saved artifacts:")
    print(f"- {model_path}")
    print(f"- {scaler_path}")
    print(f"- {metrics_path}")
    print(f"- {history_path}")

    print("Final test metrics:")
    for metric_name, value in metrics["test"].items():
        print(f"{metric_name}: {value}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="GraphSAGE binary IDS training on CIC-IDS-2017")
    parser.add_argument(
        "--dataset-dir",
        type=str,
        default=os.path.join(os.getcwd(), "Dataset"),
        help="Path to folder containing all CIC-IDS-2017 CSV files",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=os.path.join(os.getcwd(), "Model"),
        help="Path where model and metrics artifacts will be saved",
    )
    parser.add_argument("--epochs", type=int, default=120, help="Number of training epochs")
    parser.add_argument("--learning-rate", type=float, default=0.001, help="Adam learning rate")
    parser.add_argument(
        "--device",
        type=str,
        default="auto",
        choices=["auto", "cuda", "cpu"],
        help="Training device: auto (prefer CUDA), cuda, or cpu",
    )
    parser.add_argument(
        "--mixed-precision",
        action="store_true",
        help="Enable AMP mixed precision on CUDA for faster training",
    )

    main(parser.parse_args())
