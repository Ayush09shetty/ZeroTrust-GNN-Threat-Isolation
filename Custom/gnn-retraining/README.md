# GNN retraining workspace

This folder isolates a copy of the existing data and future retraining outputs. `data/legacy_master.csv` is an unchanged copy for investigation, not a corrected or independently validated dataset. `data/audit.json` describes that copy. Preserve the original PCAPs and metadata under `Custom/zaso-dataset`.

## Findings

* The saved temporal test has 162 windows but only **one** reconnaissance test window, and just one held-out experiment per class. Windows from one experiment are correlated, so 99.4% accuracy does not establish real-world performance.
* The legacy data has only 3 benign and 4 web experiments, with 1,880 benign versus 45 web flow rows. Some lateral rows lack HTTP and ICMP fields. Zero-filling missing instrumentation can encode the extractor or class instead of traffic behavior.
* Class-specific extractors use different aggregation and timeouts. Training uses five-second graphs built from flow start times, but long flows can cross windows. Live agent batches and feature extraction differ. HTTP content features are unavailable in the live agent, and the live conversion uses the source port number as a count of unique source ports. A model trained on these definitions cannot be assumed compatible with live traffic.
* The network backend currently assigns one graph-level label to every flow in a submitted batch. A graph label does not identify which flow or host caused it. Treat those alerts as window-level only until attribution and windows are redesigned.
* Labels identify capture/experiment categories, not necessarily every packet's behavior. A mixed attack and benign window needs verified window-level ground truth; majority voting can hide attacks. The graph builder now rejects mixed-label windows rather than silently assigning the majority class.

## Prepare data

Collect many independent sessions for each class, particularly benign, reconnaissance, and web. Include benign scans/health checks, ordinary browsing and automated web traffic, attacks mixed with background traffic, different hosts/services, rates and tools. Record session IDs, capture points, start/end times, attack intervals, source/target, scenario and labeling evidence separately. Avoid class-specific capture or preprocessing. Use one packet-to-flow implementation and identical features, units, direction and five-second window rules for all classes and the deployed agent. Do not fabricate missing HTTP or ICMP measurements as zero; omit unsupported features consistently from both training and inference or implement them in both. Preserve the difference between unknown and measured zero. Re-extract from PCAPs only after defining these rules. Reserve genuinely independent sessions or environments for final testing.

Put a reviewed normalized CSV with the required columns in `data/reviewed_master.csv`. `legacy_master.csv` contains the schema but has missing fields and is intentionally rejected by the new graph builder. Run:

```bash
python Custom/gnn-retraining/audit_dataset.py Custom/gnn-retraining/data/reviewed_master.csv --output Custom/gnn-retraining/data/reviewed_audit.json
```

Inspect missing values, feature distributions and capture provenance; the audit cannot verify labels or extraction consistency. Do not train until these issues are resolved. Do not use random copies or synthetic duplicates as independent experiments.

## Train after review

From the repository root in an environment with `Custom/gnn-model/requirements.txt` installed:

```bash
export ZASO_DATASET="$PWD/Custom/gnn-retraining/data/reviewed_master.csv"
export ZASO_GRAPH_DIR="$PWD/Custom/gnn-retraining/graphs"
export ZASO_RESULT_DIR="$PWD/Custom/gnn-retraining/results"
python Custom/gnn-model/build_temporal_graphs.py
python Custom/gnn-model/train_temporal_gnn.py
```

The builder rejects missing timestamps, missing numeric features and mixed-label windows. Training splits by experiment and now fails if all classes cannot be represented in each partition. It saves the exact training-only normalization and experiment split with the model. Review per-class support, confusion matrix, per-experiment errors and especially benign-to-recon and web-to-recon errors. Repeat evaluation across independent session or environment splits; select settings only on training/validation and leave the final test untouched. A fixed random split and confidence score do not guarantee generalization or calibration.

Do not deploy these artifacts until the live graph builder and collector match the reviewed training pipeline and integration tests replay the same traffic through both paths. The existing service still loads the old artifact paths; new artifacts are deliberately isolated.
