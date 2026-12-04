from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import requests
import sklearn
import torch
import torch_geometric
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent.parent
GRAPH_FILE = BASE_DIR / "temporal_graphs" / "zaso_temporal_graphs.pt"
SOURCE_DATASET = BASE_DIR.parent / "zaso-dataset" / "flows" / "zaso_master_dataset.csv"
RESULTS_DIR = BASE_DIR / "temporal_gnn_results"
CHECKPOINT_FILE = RESULTS_DIR / "temporal_gnn_best.pt"
NORMALIZATION_FILE = RESULTS_DIR / "feature_normalization.pt"
SAVED_PREDICTIONS_FILE = RESULTS_DIR / "test_predictions.csv"
API_DIR = PROJECT_ROOT / "Application" / "Backend" / "top5_api"

sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(API_DIR))

import build_temporal_graphs as graph_builder  # noqa: E402
import train_temporal_gnn as trainer  # noqa: E402
from temporal_model import build_graph, load_temporal_model  # noqa: E402

CLASS_NAMES = trainer.CLASS_NAMES


def synchronize(device: torch.device) -> None:
    if device.type == "cuda":
        torch.cuda.synchronize(device)


def summarize_ms(values: list[float]) -> dict[str, float | int]:
    if not values:
        raise ValueError("Cannot summarize an empty measurement set.")
    return {
        "sample_count": len(values),
        "mean": float(statistics.mean(values)),
        "p50": float(np.percentile(values, 50)),
        "p95": float(np.percentile(values, 95)),
        "p99": float(np.percentile(values, 99)),
        "min": float(min(values)),
        "max": float(max(values)),
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as input_file:
        for chunk in iter(lambda: input_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cpu_model_name() -> str:
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        ) as processor_key:
            return str(winreg.QueryValueEx(processor_key, "ProcessorNameString")[0]).strip()
    except (ImportError, OSError):
        return platform.processor() or "not reported by platform module"


def prepare_graph(graph, normalization: dict[str, torch.Tensor], device: torch.device):
    prepared = graph.clone()
    prepared.x = (prepared.x - normalization["node_mean"]) / normalization["node_std"]
    prepared.edge_attr = (
        prepared.edge_attr - normalization["edge_mean"]
    ) / normalization["edge_std"]
    return prepared.to(device)


def run_model(model, graph, device: torch.device) -> torch.Tensor:
    with torch.inference_mode():
        logits = model(graph)
        return torch.softmax(logits, dim=1)[0]


def load_test_graphs() -> tuple[list[Any], list[Any], list[Any], list[Any]]:
    for required_file in (GRAPH_FILE, CHECKPOINT_FILE, NORMALIZATION_FILE, SAVED_PREDICTIONS_FILE):
        if not required_file.exists():
            raise FileNotFoundError(f"Required temporal GNN artifact not found: {required_file}")

    graphs = torch.load(GRAPH_FILE, map_location="cpu", weights_only=False)
    train_indices, validation_indices, test_indices = trainer.split_indices(graphs)
    train_graphs = [graphs[index] for index in train_indices]
    validation_graphs = [graphs[index] for index in validation_indices]
    test_graphs = [graphs[index] for index in test_indices]

    normalization = torch.load(NORMALIZATION_FILE, map_location="cpu", weights_only=False)
    node_mean, node_std, edge_mean, edge_std = trainer.normalize_graphs(train_graphs)
    expected_normalization = {
        "node_mean": node_mean,
        "node_std": node_std,
        "edge_mean": edge_mean,
        "edge_std": edge_std,
    }
    for name, value in expected_normalization.items():
        if not torch.allclose(value, normalization[name], rtol=1e-5, atol=1e-6):
            raise RuntimeError(
                f"Saved {name} does not match the current experiment-disjoint split. "
                "Regenerate the temporal normalization artifact before benchmarking."
            )

    return graphs, train_graphs, validation_graphs, test_graphs


def measure_graph_construction(test_graphs: list[Any]) -> dict[str, Any]:
    if not SOURCE_DATASET.exists():
        return {
            "status": "not_measured",
            "reason": f"Source flow CSV not found: {SOURCE_DATASET}",
        }

    df = pd.read_csv(SOURCE_DATASET)
    required_columns = graph_builder.EDGE_FEATURES + [
        "experiment_id",
        "source_ip",
        "destination_ip",
        "attack_type",
        "protocol",
        "timestamp",
    ]
    missing = [column for column in required_columns if column not in df.columns]
    if missing:
        raise ValueError(f"Source flow CSV is missing required columns: {missing}")

    df["attack_type"] = df["attack_type"].map(graph_builder.normalize_attack_type)
    unknown = sorted(set(df["attack_type"]) - set(graph_builder.CLASS_MAPPING))
    if unknown:
        raise ValueError(f"Source flow CSV contains unknown classes: {unknown}")
    df["protocol"] = df["protocol"].map(graph_builder.normalize_protocol)
    df["timestamp"] = pd.to_numeric(df["timestamp"], errors="coerce").fillna(0)
    for column in graph_builder.EDGE_FEATURES:
        df[column] = pd.to_numeric(df[column], errors="coerce")
        df[column] = df[column].replace([np.inf, -np.inf], np.nan).fillna(0)
    for column in ("packets_per_sec", "bytes_per_sec"):
        df[column] = np.log1p(df[column].clip(lower=0))

    expected = {
        (str(graph.experiment_id), int(graph.window_id)): int(graph.y.item())
        for graph in test_graphs
    }
    durations_ms = []
    graph_sizes = []
    for experiment_id, experiment in df.groupby("experiment_id", sort=True):
        experiment = experiment.sort_values("timestamp").copy()
        experiment["relative_time"] = experiment["timestamp"] - experiment["timestamp"].min()
        experiment["window_id"] = (
            experiment["relative_time"] // graph_builder.WINDOW_SECONDS
        ).astype(int)
        for window_id, group in experiment.groupby("window_id", sort=True):
            key = (str(experiment_id), int(window_id))
            if key not in expected:
                continue
            started = time.perf_counter()
            rebuilt = graph_builder.build_window_graph(key[0], key[1], group)
            durations_ms.append((time.perf_counter() - started) * 1000)
            if int(rebuilt.y.item()) != expected[key]:
                raise RuntimeError(f"Rebuilt graph label differs for test graph {key}.")
            graph_sizes.append({"nodes": rebuilt.num_nodes, "edges": rebuilt.num_edges})

    if len(durations_ms) != len(expected):
        raise RuntimeError(
            f"Rebuilt {len(durations_ms)} test graphs but expected {len(expected)}. "
            "The source CSV and saved graph artifact may not match."
        )
    return {
        "status": "measured",
        "scope": "build_window_graph only; CSV loading, preprocessing, and window grouping excluded",
        "window_seconds": graph_builder.WINDOW_SECONDS,
        "test_windows_rebuilt": len(durations_ms),
        "latency_ms_per_window": summarize_ms(durations_ms),
        "mean_nodes_per_window": float(np.mean([size["nodes"] for size in graph_sizes])),
        "mean_edges_per_window": float(np.mean([size["edges"] for size in graph_sizes])),
    }


def load_live_test_payloads(test_graphs: list[Any]) -> dict[tuple[str, int], list[dict[str, Any]]]:
    df = pd.read_csv(SOURCE_DATASET)
    required_columns = graph_builder.EDGE_FEATURES + [
        "experiment_id",
        "source_ip",
        "destination_ip",
        "timestamp",
    ]
    missing = [column for column in required_columns if column not in df.columns]
    if missing:
        raise ValueError(f"Source flow CSV is missing required columns: {missing}")

    df["timestamp"] = pd.to_numeric(df["timestamp"], errors="coerce").fillna(0)
    for column in graph_builder.EDGE_FEATURES:
        df[column] = pd.to_numeric(df[column], errors="coerce")
        df[column] = df[column].replace([np.inf, -np.inf], np.nan).fillna(0)

    expected = {
        (str(graph.experiment_id), int(graph.window_id)) for graph in test_graphs
    }
    payloads: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for experiment_id, experiment in df.groupby("experiment_id", sort=True):
        experiment = experiment.sort_values("timestamp").copy()
        experiment["relative_time"] = experiment["timestamp"] - experiment["timestamp"].min()
        experiment["window_id"] = (
            experiment["relative_time"] // graph_builder.WINDOW_SECONDS
        ).astype(int)
        for window_id, group in experiment.groupby("window_id", sort=True):
            key = (str(experiment_id), int(window_id))
            if key not in expected:
                continue
            flows = []
            for row in group.to_dict("records"):
                flow = {
                    "src_ip": str(row["source_ip"]),
                    "dst_ip": str(row["destination_ip"]),
                }
                flow.update(
                    {name: float(row[name]) for name in graph_builder.EDGE_FEATURES}
                )
                flows.append(flow)
            payloads[key] = flows

    if payloads.keys() != expected:
        raise RuntimeError(
            f"Could not create a raw-flow request for every test graph: "
            f"expected {len(expected)}, built {len(payloads)}."
        )
    return payloads


def measure_graph_builder_parity(
    all_graphs: list[Any],
    test_graphs: list[Any],
    payloads: dict[tuple[str, int], list[dict[str, Any]]],
) -> dict[str, Any]:
    offline_by_key = {
        (str(graph.experiment_id), int(graph.window_id)): graph
        for graph in all_graphs
    }
    max_node_difference = 0.0
    max_edge_difference = 0.0
    node_mismatch_count = 0
    edge_mismatch_count = 0
    topology_mismatch_count = 0

    for graph in test_graphs:
        key = (str(graph.experiment_id), int(graph.window_id))
        offline = offline_by_key[key]
        serving = build_graph(payloads[key])
        node_difference = float((offline.x - serving.x).abs().max().item())
        edge_difference = float(
            (offline.edge_attr - serving.edge_attr).abs().max().item()
        )
        max_node_difference = max(max_node_difference, node_difference)
        max_edge_difference = max(max_edge_difference, edge_difference)
        node_mismatch_count += not torch.allclose(
            offline.x, serving.x, rtol=1e-5, atol=1e-5
        )
        edge_mismatch_count += not torch.allclose(
            offline.edge_attr, serving.edge_attr, rtol=1e-5, atol=1e-5
        )
        topology_mismatch_count += not torch.equal(
            offline.edge_index, serving.edge_index
        )

    return {
        "status": "measured",
        "compared_test_graphs": len(test_graphs),
        "node_feature_mismatch_graphs": int(node_mismatch_count),
        "edge_feature_mismatch_graphs": int(edge_mismatch_count),
        "edge_topology_mismatch_graphs": int(topology_mismatch_count),
        "maximum_absolute_node_feature_difference": max_node_difference,
        "maximum_absolute_edge_feature_difference": max_edge_difference,
        "input_scope": "raw held-out CSV edge features, not features produced by the live packet agent",
    }


def measure_live_api(
    test_graphs: list[Any],
    offline_predictions: list[str],
    base_url: str,
    warmup_requests: int,
    payloads: dict[tuple[str, int], list[dict[str, Any]]],
) -> dict[str, Any]:
    session = requests.Session()
    session.trust_env = False
    health_response = session.get(f"{base_url.rstrip('/')}/health", timeout=15)
    health_response.raise_for_status()
    health = health_response.json()
    if not health.get("temporal_gnn_enabled"):
        raise RuntimeError("The live service reports temporal GNN inference disabled.")

    first_payload = {"flows": payloads[
        (str(test_graphs[0].experiment_id), int(test_graphs[0].window_id))
    ]}
    for _ in range(warmup_requests):
        response = session.post(
            f"{base_url.rstrip('/')}/predict-temporal",
            json=first_payload,
            timeout=60,
        )
        response.raise_for_status()

    true_labels = []
    live_predictions = []
    latencies_ms = []
    request_started = time.perf_counter()
    for graph in test_graphs:
        key = (str(graph.experiment_id), int(graph.window_id))
        started = time.perf_counter()
        response = session.post(
            f"{base_url.rstrip('/')}/predict-temporal",
            json={"flows": payloads[key]},
            timeout=60,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000
        response.raise_for_status()
        result = response.json()
        prediction = str(result.get("predicted_class", ""))
        if prediction not in CLASS_NAMES:
            raise RuntimeError(f"Unexpected live model response for {key}: {result}")
        latencies_ms.append(elapsed_ms)
        true_labels.append(int(graph.y.item()))
        live_predictions.append(prediction)
    request_elapsed_seconds = time.perf_counter() - request_started
    live_indices = [CLASS_NAMES.index(prediction) for prediction in live_predictions]
    labels = list(range(len(CLASS_NAMES)))
    report = classification_report(
        true_labels,
        live_indices,
        labels=labels,
        target_names=CLASS_NAMES,
        output_dict=True,
        zero_division=0,
    )
    prediction_mismatches = [
        {
            "experiment_id": str(graph.experiment_id),
            "window_id": int(graph.window_id),
            "expected": expected,
            "offline_model": offline,
            "live_api": live,
        }
        for graph, expected, offline, live in zip(
            test_graphs,
            [CLASS_NAMES[label] for label in true_labels],
            offline_predictions,
            live_predictions,
        )
        if offline != live
    ]
    dataset_label_errors = [
        {
            "experiment_id": str(graph.experiment_id),
            "window_id": int(graph.window_id),
            "expected": expected,
            "offline_model": offline,
            "live_api": live,
        }
        for graph, expected, offline, live in zip(
            test_graphs,
            [CLASS_NAMES[label] for label in true_labels],
            offline_predictions,
            live_predictions,
        )
        if expected != live
    ]
    session.close()
    return {
        "status": "measured",
        "url": base_url.rstrip("/"),
        "health": health,
        "request_count": len(test_graphs),
        "warmup_requests_excluded": warmup_requests,
        "request_scope": "localhost HTTP round trip including JSON serialization, service graph construction, normalization, model inference, and response parsing",
        "input_scope": "five-second held-out windows reconstructed from raw dataset rows and sent with all training edge features",
        "agent_payload_comparability": "partially aligned: the agent now emits five-second windows and derives SSH/source-port context; HTTP parsing only sees complete plaintext request lines, and live capture window/feature distributions still require validation",
        "http_round_trip_latency_ms": summarize_ms(latencies_ms),
        "sequential_http_window_throughput_per_second": float(
            len(test_graphs) / request_elapsed_seconds
        ),
        "dataset_replay_classification": {
            "accuracy": float(accuracy_score(true_labels, live_indices)),
            "macro_f1": float(f1_score(true_labels, live_indices, average="macro", zero_division=0)),
            "weighted_f1": float(f1_score(true_labels, live_indices, average="weighted", zero_division=0)),
            "per_class": report,
        },
        "agreement_with_offline_predictions": {
            "matches": len(test_graphs) - sum(
                live != offline for live, offline in zip(live_predictions, offline_predictions)
            ),
            "compared": len(test_graphs),
        },
        "live_offline_disagreements": prediction_mismatches,
        "dataset_label_errors": dataset_label_errors,
        "not_measured": [
            "live agent-to-Django command delivery",
            "firewall enforcement and verified connectivity change",
            "containment and propagation reduction",
            "live packet capture throughput",
        ],
    }


def verify_saved_predictions(test_graphs: list[Any], predictions: list[str]) -> dict[str, Any]:
    saved = pd.read_csv(SAVED_PREDICTIONS_FILE)
    saved_by_key = {
        (str(row.experiment_id), int(row.window_id)): (str(row.actual), str(row.predicted))
        for row in saved.itertuples(index=False)
    }
    current_by_key = {
        (str(graph.experiment_id), int(graph.window_id)): (
            CLASS_NAMES[int(graph.y.item())], prediction
        )
        for graph, prediction in zip(test_graphs, predictions)
    }
    if saved_by_key.keys() != current_by_key.keys():
        raise RuntimeError(
            "The current test split does not match saved test_predictions.csv. "
            "Refusing to report benchmark metrics against a different test set."
        )
    mismatches = [
        key for key in current_by_key if saved_by_key[key] != current_by_key[key]
    ]
    result = {
        "matches_saved_test_predictions": not mismatches,
        "compared_graphs": len(current_by_key),
        "mismatch_count": len(mismatches),
    }
    if mismatches:
        raise RuntimeError(f"Saved prediction consistency check failed: {result}")
    return result


def benchmark_inference(
    model,
    test_graphs: list[Any],
    normalization: dict[str, torch.Tensor],
    device: torch.device,
    warmup_iterations: int,
    latency_repeats: int,
) -> tuple[list[str], dict[str, Any]]:
    prepared_graphs = [prepare_graph(graph, normalization, device) for graph in test_graphs]
    warmup_graph = prepared_graphs[0]
    for _ in range(warmup_iterations):
        run_model(model, warmup_graph, device)
    synchronize(device)

    forward_latencies_ms = []
    for graph in prepared_graphs:
        for _ in range(latency_repeats):
            synchronize(device)
            started = time.perf_counter()
            run_model(model, graph, device)
            synchronize(device)
            forward_latencies_ms.append((time.perf_counter() - started) * 1000)

    predictions = []
    synchronize(device)
    throughput_started = time.perf_counter()
    for graph in prepared_graphs:
        probabilities = run_model(model, graph, device)
        predictions.append(CLASS_NAMES[int(probabilities.argmax().item())])
    synchronize(device)
    throughput_seconds = time.perf_counter() - throughput_started

    pipeline_latencies_ms = []
    for graph in test_graphs:
        for _ in range(latency_repeats):
            synchronize(device)
            started = time.perf_counter()
            prepared = prepare_graph(graph, normalization, device)
            run_model(model, prepared, device)
            synchronize(device)
            pipeline_latencies_ms.append((time.perf_counter() - started) * 1000)

    measured = {
        "status": "measured",
        "device": str(device),
        "graph_count": len(test_graphs),
        "warmup_iterations": warmup_iterations,
        "latency_repeats_per_graph": latency_repeats,
        "forward_only_latency_ms_per_graph": summarize_ms(forward_latencies_ms),
        "normalization_transfer_and_forward_latency_ms_per_graph": summarize_ms(
            pipeline_latencies_ms
        ),
        "sequential_forward_throughput_graphs_per_second": float(
            len(test_graphs) / throughput_seconds
        ),
        "throughput_scope": "prebuilt, normalized test graphs; model scoring only; excludes capture, graph construction, API, queueing, and isolation",
        "end_to_end_streaming_throughput": {
            "status": "not_measured",
            "reason": "This benchmark replays finite saved graph windows; it does not capture a live packet/flow stream.",
        },
    }
    return predictions, measured


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Reproduce and benchmark the saved temporal GNN on its experiment-disjoint test split."
    )
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument(
        "--live-api-url",
        default=None,
        help="Optionally test a running temporal service, for example http://127.0.0.1:8001",
    )
    parser.add_argument("--output", type=Path, default=RESULTS_DIR / "research_benchmark.json")
    args = parser.parse_args()
    if args.warmup < 0 or args.repeats < 1:
        parser.error("--warmup must be nonnegative and --repeats must be at least 1")

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    graphs, train_graphs, validation_graphs, test_graphs = load_test_graphs()
    normalization = torch.load(NORMALIZATION_FILE, map_location="cpu", weights_only=False)
    model, _ = load_temporal_model(CHECKPOINT_FILE, NORMALIZATION_FILE, device)

    predictions, inference_results = benchmark_inference(
        model,
        test_graphs,
        normalization,
        device,
        args.warmup,
        args.repeats,
    )
    consistency = verify_saved_predictions(test_graphs, predictions)
    live_test_payloads = load_live_test_payloads(test_graphs)
    feature_parity = measure_graph_builder_parity(
        graphs, test_graphs, live_test_payloads
    )
    y_true = [int(graph.y.item()) for graph in test_graphs]
    y_pred = [CLASS_NAMES.index(prediction) for prediction in predictions]
    class_report = classification_report(
        y_true,
        y_pred,
        labels=list(range(len(CLASS_NAMES))),
        target_names=CLASS_NAMES,
        output_dict=True,
        zero_division=0,
    )

    experiment_counts = {
        "train": len({str(graph.experiment_id) for graph in train_graphs}),
        "validation": len({str(graph.experiment_id) for graph in validation_graphs}),
        "test": len({str(graph.experiment_id) for graph in test_graphs}),
    }
    test_experiments = sorted({str(graph.experiment_id) for graph in test_graphs})
    result = {
        "evaluation": {
            "model": "EdgeAwareTemporalGNN",
            "claim_scope": "local reproduction/benchmark of saved repository artifacts; not an external validation",
            "benchmark_timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "numpy_version": np.__version__,
            "pandas_version": pd.__version__,
            "scikit_learn_version": sklearn.__version__,
            "pytorch_version": torch.__version__,
            "torch_geometric_version": torch_geometric.__version__,
            "device": str(device),
            "cuda_available": torch.cuda.is_available(),
            "cuda_device": torch.cuda.get_device_name(0) if device.type == "cuda" else None,
            "host_platform": platform.platform(),
            "cpu_model": cpu_model_name(),
            "logical_cpu_count": os.cpu_count(),
            "artifact_sha256": {
                "temporal_graphs": sha256_file(GRAPH_FILE),
                "model_checkpoint": sha256_file(CHECKPOINT_FILE),
                "training_normalization": sha256_file(NORMALIZATION_FILE),
                "source_flow_csv": sha256_file(SOURCE_DATASET),
            },
            "dataset_graphs": len(graphs),
            "split_graphs": {
                "train": len(train_graphs),
                "validation": len(validation_graphs),
                "test": len(test_graphs),
            },
            "split_experiments": experiment_counts,
            "test_experiment_ids": test_experiments,
            "test_class_support": {
                name: int(sum(CLASS_NAMES[label] == name for label in y_true))
                for name in CLASS_NAMES
            },
            "saved_prediction_reproduction": consistency,
            "classification": {
                "accuracy": float(accuracy_score(y_true, y_pred)),
                "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
                "weighted_f1": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
                "per_class": class_report,
                "confusion_matrix": confusion_matrix(
                    y_true, y_pred, labels=list(range(len(CLASS_NAMES)))
                ).tolist(),
                "confidence_intervals": "not calculated",
            },
        },
        "graph_construction": measure_graph_construction(test_graphs),
        "offline_vs_serving_graph_parity": feature_parity,
        "inference": inference_results,
        "response_and_containment": {
            metric: {
                "status": "not_measured",
                "reason": "The temporal GNN benchmark has no live agent, network enforcement probe, or matched attack/no-isolation trial.",
            }
            for metric in (
                "command_delivery_latency",
                "isolation_enforcement_latency",
                "isolation_success_rate",
                "false_isolation_rate",
                "false_isolation_recovery_time",
                "containment_success",
                "propagation_reduction",
            )
        },
        "reproducibility_notes": [
            "The test split is recreated with train_temporal_gnn.split_indices and must match saved test_predictions.csv.",
            "Saved train-split normalization statistics are checked against a fresh calculation before evaluation.",
            "Latency is local process timing and must not be presented as deployed end-to-end latency.",
            "No confidence intervals are computed; test windows from the same experiment are not independent trials.",
        ],
    }
    if args.live_api_url:
        result["live_http_api"] = measure_live_api(
            test_graphs,
            predictions,
            args.live_api_url,
            min(args.warmup, 5),
            payloads=live_test_payloads,
        )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as output_file:
        json.dump(result, output_file, indent=2)
    print(json.dumps(result, indent=2))
    print(f"\nSaved benchmark results to: {args.output.resolve()}")


if __name__ == "__main__":
    main()
