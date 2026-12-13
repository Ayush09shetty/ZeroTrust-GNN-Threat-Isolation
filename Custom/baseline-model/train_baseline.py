from __future__ import annotations

import json
import os
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from xgboost import XGBClassifier

warnings.filterwarnings("ignore", category=FutureWarning)

BASE_DIR = Path(__file__).resolve().parent.parent
DATASET = BASE_DIR / "zaso-dataset" / "flows" / "zaso_master_dataset.csv"
OUTPUT_DIR = Path(__file__).resolve().parent
RANDOM_STATE = 42

CLASS_NAMES = [
    "BENIGN",
    "RECONNAISSANCE",
    "BRUTE_FORCE",
    "DOS",
    "WEB_ATTACK",
    "LATERAL_MOVEMENT",
]
CLASS_MAPPING = {name: index for index, name in enumerate(CLASS_NAMES)}

NUMERIC_FEATURES = [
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
CATEGORICAL_FEATURES = ["protocol"]
FEATURES = NUMERIC_FEATURES + CATEGORICAL_FEATURES


def canonical_attack_type(value: object) -> str:
    normalized = str(value or "").strip().upper().replace("-", "_")
    aliases = {"DOS": "DOS", "DO_S": "DOS"}
    return aliases.get(normalized, normalized)


def canonical_protocol(value: object) -> str:
    normalized = str(value or "").strip().upper()
    return {
        "1": "ICMP",
        "6": "TCP",
        "17": "UDP",
    }.get(normalized, normalized or "UNKNOWN")


def build_preprocessor() -> ColumnTransformer:
    numeric_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="constant", fill_value=0)),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            (
                "encoder",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
            ),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("numeric", numeric_pipeline, NUMERIC_FEATURES),
            ("categorical", categorical_pipeline, CATEGORICAL_FEATURES),
        ]
    )


def choose_group_split(
    X: pd.DataFrame,
    y: pd.Series,
    groups: pd.Series,
    test_size: float,
    seed_offset: int = 0,
    min_test_groups_per_class: int = 1,
) -> tuple[np.ndarray, np.ndarray]:
    """Choose a group split that retains every class when the data permits it."""
    best: tuple[float, np.ndarray, np.ndarray] | None = None
    target_test_counts = y.value_counts(normalize=True).sort_index()

    for attempt in range(200):
        splitter = GroupShuffleSplit(
            n_splits=1,
            test_size=test_size,
            random_state=RANDOM_STATE + seed_offset + attempt,
        )
        train_idx, test_idx = next(splitter.split(X, y, groups=groups))
        train_classes = set(y.iloc[train_idx])
        test_classes = set(y.iloc[test_idx])
        test_group_counts = (
            pd.DataFrame({"target": y.iloc[test_idx].to_numpy(), "group": groups.iloc[test_idx].to_numpy()})
            .groupby("target")["group"]
            .nunique()
        )
        missing_penalty = 1000 * (
            len(set(CLASS_MAPPING.values()) - train_classes)
            + len(
                [
                    class_id
                    for class_id in CLASS_MAPPING.values()
                    if test_group_counts.get(class_id, 0) < min_test_groups_per_class
                ]
            )
        )
        test_distribution = y.iloc[test_idx].value_counts(normalize=True).sort_index()
        distribution_error = sum(
            abs(test_distribution.get(class_id, 0) - target_test_counts.get(class_id, 0))
            for class_id in CLASS_MAPPING.values()
        )
        score = missing_penalty + distribution_error
        if best is None or score < best[0]:
            best = (score, train_idx, test_idx)
            if missing_penalty == 0 and distribution_error < 0.12:
                break

    if best is None:
        raise RuntimeError("Unable to create a group-level split.")
    return best[1], best[2]


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 70)
    print("ZASO MULTICLASS XGBOOST BASELINE MODEL")
    print("=" * 70)
    print(f"Dataset: {DATASET}")

    if not DATASET.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET}")

    df = pd.read_csv(DATASET)
    print(f"Dataset shape: {df.shape}")

    missing_columns = [column for column in FEATURES + ["attack_type", "experiment_id"] if column not in df]
    if missing_columns:
        raise ValueError(f"Missing required columns: {missing_columns}")

    df["canonical_attack_type"] = df["attack_type"].map(canonical_attack_type)
    unknown_classes = sorted(set(df["canonical_attack_type"]) - set(CLASS_MAPPING))
    if unknown_classes:
        raise ValueError(f"Unknown attack classes found: {unknown_classes}")

    df["target"] = df["canonical_attack_type"].map(CLASS_MAPPING).astype(int)
    print("\nClass distribution:")
    print(df["canonical_attack_type"].value_counts().to_string())

    X = df[FEATURES].copy()
    y = df["target"]
    groups = df["experiment_id"].astype(str)

    for column in NUMERIC_FEATURES:
        X[column] = pd.to_numeric(X[column], errors="coerce")
    X[NUMERIC_FEATURES] = X[NUMERIC_FEATURES].replace([np.inf, -np.inf], np.nan)
    X["packets_per_sec"] = np.log1p(X["packets_per_sec"].clip(lower=0))
    X["bytes_per_sec"] = np.log1p(X["bytes_per_sec"].clip(lower=0))
    X["protocol"] = X["protocol"].map(canonical_protocol)

    train_idx, temp_idx = choose_group_split(
        X, y, groups, test_size=0.30, min_test_groups_per_class=2
    )
    val_relative_idx, test_relative_idx = choose_group_split(
        X.iloc[temp_idx], y.iloc[temp_idx], groups.iloc[temp_idx], test_size=0.50, seed_offset=1000
    )
    val_idx = temp_idx[val_relative_idx]
    test_idx = temp_idx[test_relative_idx]

    train_groups = set(groups.iloc[train_idx])
    val_groups = set(groups.iloc[val_idx])
    test_groups = set(groups.iloc[test_idx])
    if train_groups & val_groups or train_groups & test_groups or val_groups & test_groups:
        raise RuntimeError("Experiment leakage detected between dataset splits.")

    print("\nSplit sizes:")
    print(f"Train      : {len(train_idx)} rows, {len(train_groups)} experiments")
    print(f"Validation : {len(val_idx)} rows, {len(val_groups)} experiments")
    print(f"Test       : {len(test_idx)} rows, {len(test_groups)} experiments")
    print("No experiment leakage detected.")

    preprocessor = build_preprocessor()
    X_train = preprocessor.fit_transform(X.iloc[train_idx])
    X_val = preprocessor.transform(X.iloc[val_idx])
    X_test = preprocessor.transform(X.iloc[test_idx])
    print(f"Processed feature count: {X_train.shape[1]}")

    train_labels = y.iloc[train_idx].to_numpy()
    class_counts = np.bincount(train_labels, minlength=len(CLASS_NAMES))
    class_weights = {
        class_id: len(train_labels) / (len(CLASS_NAMES) * count) if count else 1.0
        for class_id, count in enumerate(class_counts)
    }
    sample_weights = np.array([class_weights[int(label)] for label in train_labels])

    model = XGBClassifier(
        objective="multi:softprob",
        num_class=len(CLASS_NAMES),
        n_estimators=300,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        min_child_weight=2,
        random_state=RANDOM_STATE,
        eval_metric="mlogloss",
        tree_method="hist",
    )
    print("\nTraining XGBoost baseline...")
    model.fit(
        X_train,
        train_labels,
        sample_weight=sample_weights,
        eval_set=[(X_val, y.iloc[val_idx])],
        verbose=False,
    )

    test_predictions = model.predict(X_test).astype(int)
    test_labels = y.iloc[test_idx].to_numpy()
    report = classification_report(
        test_labels,
        test_predictions,
        labels=list(range(len(CLASS_NAMES))),
        target_names=CLASS_NAMES,
        output_dict=True,
        zero_division=0,
    )
    metrics = {
        "accuracy": float(accuracy_score(test_labels, test_predictions)),
        "macro_f1": float(f1_score(test_labels, test_predictions, average="macro")),
        "weighted_f1": float(f1_score(test_labels, test_predictions, average="weighted")),
        "classification_report": report,
        "split_rows": {"train": len(train_idx), "validation": len(val_idx), "test": len(test_idx)},
        "split_experiments": {"train": len(train_groups), "validation": len(val_groups), "test": len(test_groups)},
        "class_mapping": CLASS_MAPPING,
    }

    print("\nFinal test results:")
    print(f"Accuracy   : {metrics['accuracy']:.4f}")
    print(f"Macro F1   : {metrics['macro_f1']:.4f}")
    print(f"Weighted F1: {metrics['weighted_f1']:.4f}")
    print("\nClassification report:")
    print(classification_report(test_labels, test_predictions, labels=list(range(len(CLASS_NAMES))), target_names=CLASS_NAMES, zero_division=0))

    pd.DataFrame(
        confusion_matrix(test_labels, test_predictions, labels=list(range(len(CLASS_NAMES)))),
        index=CLASS_NAMES,
        columns=CLASS_NAMES,
    ).to_csv(OUTPUT_DIR / "confusion_matrix.csv")
    pd.DataFrame(
        {
            "experiment_id": groups.iloc[test_idx].to_numpy(),
            "actual": [CLASS_NAMES[label] for label in test_labels],
            "predicted": [CLASS_NAMES[label] for label in test_predictions],
        }
    ).to_csv(OUTPUT_DIR / "baseline_test_predictions.csv", index=False)
    pd.DataFrame({"class_name": CLASS_NAMES, "class_id": range(len(CLASS_NAMES))}).to_csv(
        OUTPUT_DIR / "class_mapping.csv", index=False
    )
    with (OUTPUT_DIR / "metrics.json").open("w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=2)

    model.save_model(OUTPUT_DIR / "zaso_xgboost_baseline.json")
    joblib.dump(preprocessor, OUTPUT_DIR / "zaso_preprocessor.pkl")
    print(f"\nSaved baseline artifacts to: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()