# Reviewed temporal GNN workspace

## Current decision

**Training blocked.** No verified sessions have been submitted. The audit fails closed and there is no reviewed CSV, candidate checkpoint or evaluation. The historical 99.4% result included only one reconnaissance test window. The legacy audit found 175 rows missing ICMP and HTTP measurements. Leave the originals and deployed model in place.

The local replay covered 38 PCAPs and 76,649 packets, including 76,128 supported packets. All 590 nonempty interior windows (3,691 flow segments) matched on node features, edge indices and edge attributes between CSV round-trip and streaming replay. This is a preprocessing check. Neither real interface capture, live timing and packet drops, trained logits nor deployment integration have been validated.

| Source directory | Files | Candidate windows |
|---|---:|---:|
| benign | 4 | 165 |
| brute_force | 6 | 61 |
| dos | 9 | 99 |
| lateral_movement | 7 | 166 |
| reconnaissance | 7 | 57 |
| web_attack | 4 | 37 |
| standalone ping | 1 | 5 |

Directory names are inventory categories only. See `data/inventory.csv` for hashes and packet bounds and `data/candidates.csv` for the review queue. The four benign monitor traces overlap, and one has no supported packets. Treat multiple views of a run as correlated. The 25 metadata rows cover brute force, DoS, web attacks and lateral movement. They lack UTC offsets and verified event intervals. There are no benign or reconnaissance entries. No filename, experiment category or majority vote supplies ground truth.

## Capture and review

Use a dedicated Mininet lab with synchronized clocks. Neither local WSL environment had Mininet. No fresh sessions were collected. In an authorized monitor namespace with tcpdump, the passive helper records one fresh directory per invocation. Run it once per independent lab run. It creates a UUID, PCAP, hash, process bounds and tcpdump log. It generates no traffic or labels. Example from the repository root on Linux, with variables set for your lab:

```bash
python3 Custom/gnn-retraining/capture.py --interface "$MONITOR" --environment "$LAB" --scenario "$SCENARIO" --seconds 300 --out "$PRIVATE_CAPTURE_ROOT"
```

Keep raw evidence private. Check interface visibility, clock offset, packet drops, truncation and capture completeness. Keep independent controller and service logs with timestamps, endpoint identities, actions, outcomes and background activity. Reject unverifiable captures. Preserve original PCAPs unchanged. Record topology, host roles, service mix, workload schedule, tools and rates in the evidence bundle. A UUID alone cannot prove independence.

Obtain independent sessions covering normal user activity, scheduled benign scans and health checks, browsing, automated web requests and background traffic. Include authorized labeled recordings of all five attack categories with varying background activity. Vary hosts, load, services and tools across runs. Avoid a different monitor, subnet or extractor per class. Reserve a separate environment for the test where possible. Assign related sessions together or retain just one view. Never copy, slice or replay one run to create additional independent sessions.

Put reviewed sessions in the JSON array `data/sessions.json`. Paths resolve relative to `data/` or may be absolute. Each object needs the following fields.

| Fields | Meaning |
|---|---|
| id, environment, capture_point, scenario | Stable independent run ID and capture context |
| pcap, sha256, evidence, evidence_sha256 | Original PCAP and separate evidence file with lowercase SHA-256 hashes |
| independent, reviewer, role | Boolean true after review, reviewer name, one of train, validation_a, validation_b, test |
| windows | Array of approved decisions described below |

Each window needs integer `start` (UTC Unix seconds, divisible by five), `label`, boolean `verified` true, boolean `mixed`, `reference` identifying the exact log record and justification, `source` and `target` IPv4 addresses, and numeric `event_start` and `event_end` in epoch seconds clipped to the window. The interval is half-open. At least one matching directed packet must be present. This consistency check cannot authenticate logs or determine intent. The reviewer must verify the entire window including concurrent traffic. For mixed background and attack windows approve a single explicit graph label only when justified. Omit ambiguous, conflicting and unsupported windows. Omitted windows never default to benign.

Allowed graph labels are BENIGN, RECONNAISSANCE, BRUTE_FORCE, DOS, WEB_ATTACK and LATERAL_MOVEMENT. Normal browsing and authorized health checks need benign evidence. WEB_ATTACK means a verified attack. Labels stay in the manifest keyed by session and start. Flow rows have no attack label.

## Shared packet contract

`windows_v1.py` serves offline extraction and the isolated `shadow.py` candidate. Use one untagged Ethernet or raw IPv4 feed per session. TCP, UDP and ICMP echo are supported. Other protocols are excluded. Reject fragmented or incomplete supported packets. Use a stable 250 ms event-time reorder buffer and reject remaining timestamp regressions. Windows are epoch aligned [5k, 5k+5). Drop partial first and unclosed last windows. Idle streams wait for later packets to advance the watermark. Empty windows produce no prediction.

Within each window aggregate a bidirectional transport tuple, oriented by first observed packet, ties in capture order. Split ongoing traffic at each boundary. Direction may reverse and does not imply client identity. ICMP echo groups by address pair with structural port zero and an explicit protocol indicator. Count IP total-length bytes, directional packets and bytes, TCP flag occurrences and echo types. Duration is last minus first in seconds, including measured zero for one packet. Rates divide totals by five seconds. Unsupported HTTP content, SSH inference and source-port proxies are omitted for every class. Nodes are sorted IPs with directed degrees, incident packets and bytes, distinct peers and local transport ports. See EDGE and NODE for exact order.

## Commands

From the repository root use a Python environment with `Custom/gnn-model/requirements.txt`. The local Windows environment is `.venv\Scripts\python.exe`. Reproduce inventory and parity as needed.

```bash
python Custom/gnn-retraining/inventory.py Custom/zaso-dataset/captures Custom/gnn-retraining/data/inventory.csv
python Custom/gnn-retraining/replay.py
python -m unittest discover -s Custom/gnn-retraining
```

After review, export once. Archive prior reviewed outputs before creating a new version. The exporter refuses to overwrite the CSV.

```bash
python Custom/gnn-retraining/review.py
python Custom/gnn-retraining/audit_dataset.py Custom/gnn-retraining/data/reviewed_master.csv --output Custom/gnn-retraining/data/reviewed_audit.json
```

Inspect evidence, ranges, class balance and session counts before training. The audit reproduces the entire CSV from hashed inputs and requires every class in each of four disjoint session pools. This minimum supports two development splits with different validation sessions. It does not ensure adequate statistical power. Aim for many independent runs per class in each pool.

```bash
export ZASO_DATASET="$PWD/Custom/gnn-retraining/data/reviewed_master.csv"
export ZASO_GRAPH_DIR="$PWD/Custom/gnn-retraining/graphs"
export ZASO_RESULT_DIR="$PWD/Custom/gnn-retraining/results"
python Custom/gnn-model/build_temporal_graphs.py
python Custom/gnn-model/train_temporal_gnn.py
```

Both entrypoints recheck the audit. The trainer verifies the graph archive digest and reconstructs graphs from checked rows. Each run trains on the base pool plus the other validation pool. The validation sets are disjoint but the training sets overlap. Checkpoints store exact session assignments, feature order and training-only normalization. Compare validation macro F1 in comparison.json and inspect both runs. Each metrics.json contains class precision, recall, F1, support, confusion matrix (actual rows), per-session accuracy and matrices. predictions.csv and recon_errors.csv locate individual window errors in both directions between reconnaissance and benign or web attack.

Freeze decisions before the single final evaluation. The prespecified validation_a checkpoint is used regardless of which validation score is higher. Do not use final results to adjust settings or rerun against the same holdout.

```bash
python Custom/gnn-model/train_temporal_gnn.py --final
python Custom/gnn-retraining/shadow.py "$CHECKPOINT" --pcap "$REPLAY_PCAP"
```

For passive shadow evaluation use `--interface` instead of `--pcap`. Compare recorded and live normalized tensors and predictions under load before considering integration. The existing agent and old model service still use legacy batches and are incompatible with these artifacts. The Django ingestion source returns a temporal result once as batch_prediction and skips endpoint risk and isolation for that result. Separately scored individual flows retain their existing handling. No service was restarted or model replaced. Review any operational changes separately and obtain explicit approval before deployment. Accuracy, calibration and generalization remain unproven.
