# Research Evaluation Metrics

## Purpose

This document defines the measurements needed to evaluate the network IDS and automated isolation workflow as a research system. It separates metrics already present in the repository from measurements that still need runtime instrumentation or controlled experiments. Do not report a metric as an experimental result until it has been measured on the stated hardware, workload, and test split.

## Current Evidence and Gaps

| Area | Evidence currently present | Research gap |
|---|---|---|
| Offline classifier quality | Model artifacts report accuracy, precision/recall/F1, confusion matrices, and, for some models, ROC-AUC and false-negative rate. | Report per-class results, especially minority-class support; add confidence intervals, PR-AUC, calibration, and event-level detection results. |
| Temporal model | `Custom/gnn-model/temporal_gnn_results/metrics.json` reports test metrics on 162 test graphs from 7 held-out experiments. | The reconnaissance class has only one test graph, so its perfect score is not persuasive evidence of generalization. Repeat with more independent attack scenarios. |
| Graph construction | Offline graph builders produce graph artifacts and metadata. | No graph-construction duration or online graph-update latency is recorded. |
| Model inference | The FastAPI service exposes per-flow `/predict` and temporal `/predict-temporal`. | No inference timing, request throughput, tail latency, or concurrency benchmark is recorded. |
| Command delivery | Backend commands are timestamped when created/updated and the agent polls periodically. | No agent-received timestamp or explicit delivery timestamp; `sent` means fetched by the backend poll endpoint, not applied at the host. |
| Isolation enforcement | The agent applies/removes a Windows Firewall rule and reports command completion. | Completion is based on command success, not independent verification that traffic is blocked. Device status is marked isolated when the request is created, before agent enforcement. |
| Streaming | The agent aggregates packets into flows and posts them to the backend. | No sustained input/output rate, queue depth, packet loss, or backpressure measurements are recorded. |
| End-to-end containment | Risk policy tests check decisions such as `ISOLATE`. | No controlled attack experiment measures blocked traffic, compromised hosts, or propagation reduction. |

The `<1 ms per flow` and `8M+ flows/hour` statements in `QUICK_REFERENCE_INTERVIEW_PREP.md` are not backed by a benchmark artifact in the repository. Do not use them as research results unless the benchmark is run and its setup/results are saved. A throughput derived from latency alone is not a valid system throughput result because graph preparation, batching, API overhead, queueing, and isolation are excluded.

## Claims Supported by Saved Artifacts

These are descriptions of repository artifacts, not independently reproduced or externally validated results. Use phrasing such as "the saved test artifact reports" and cite the artifact plus its evaluation script. Re-run the exact experiment and preserve its configuration, data version, and environment before submitting these as final paper results.

| Model/artifact | What the saved artifact reports | Conditions and limits |
|---|---|---|
| Binary stratified model: [metrics.json](Model/BinaryStratifiedModel/metrics.json) | At threshold 0.55, test accuracy 93.95%, precision 98.05%, recall 88.88%, F1 93.24%, ROC-AUC 96.46%, and false-negative rate 11.12%. | The artifact reports 14,126 test rows (7,500 benign and 6,626 malicious). The metrics file does not identify a hardware/runtime benchmark. Verify the exact training code, data version, and split implementation before claiming a particular leakage-control protocol. |
| Temporal GNN: [metrics.json](Custom/gnn-model/temporal_gnn_results/metrics.json) | Test accuracy 99.38%, macro-F1 99.06%, and weighted-F1 99.39%. | The artifact reports 162 test graphs from 7 test experiments, with 35 experiments total. [train_temporal_gnn.py](Custom/gnn-model/train_temporal_gnn.py) creates experiment-disjoint splits and checks for overlap. Test support is uneven: RECONNAISSANCE has 1 graph, BRUTE_FORCE 10, and WEB_ATTACK 9. Do not interpret the 100% scores on those classes as strong generalization evidence. |
| XGBoost baseline: [metrics.json](Custom/baseline-model/metrics.json) | Test accuracy 95.23%, macro-F1 95.90%, and weighted-F1 95.09%. | The artifact reports 1,195 test rows from 6 test experiments. [train_baseline.py](Custom/baseline-model/train_baseline.py) fits preprocessing on training data and creates experiment-disjoint splits. The class supports are uneven (WEB_ATTACK 7, DOS 12, BRUTE_FORCE 12, and LATERAL_MOVEMENT 12). |
| Stratified multiclass model: [metrics.json](Model/MultiClassModel/StratifiedLeakageSafe/metrics.json) | Test accuracy 45.78%, macro-F1 26.54%, and weighted-F1 48.18%. | Preserve this result when describing this model; do not substitute a different model's higher score. The artifact should be paired with its exact training script, data, class mapping, and split description before paper use. |

These artifacts are not directly comparable as a model ranking: they report different tasks or model families, different data/split sizes, and, in the temporal GNN versus XGBoost case, different test units (graphs versus rows). A fair comparative claim requires rerunning candidates on the same frozen test set, feature availability, preprocessing, and evaluation protocol.

## Claims Not Supported Yet

The current repository does not provide measured values for graph-construction latency, model-inference latency, command-delivery latency, verified isolation-enforcement latency, streaming throughput, isolation success, false-isolation rate/recovery time, containment success, or propagation reduction. These are currently proposed metrics, not results. Do not fill them with estimates, claims from interview notes, or numbers derived from a different machine or workload.

Likewise, the saved accuracy/F1 results alone do not establish real-world generalization, zero-day detection, causal benefit from graph structure, or that automated isolation reduces attack propagation. Those require controlled, repeated experiments and an appropriate comparison baseline.

## Temporal GNN Benchmark Run

Run the reproducible local benchmark from the workspace root:

```powershell
.\.venv\Scripts\python.exe Custom\gnn-model\benchmark_temporal_gnn.py
```

The script writes the detailed measurements, test predictions, environment, and SHA-256 input fingerprints to [research_benchmark.json](Custom/gnn-model/temporal_gnn_results/research_benchmark.json). On the recorded run (2026-10-06, Windows 10, Intel Core i5-12500H, Python 3.11.0, PyTorch 2.13.0 CPU), it reproduced all 162 saved test predictions with zero mismatches. The reported classification metrics were accuracy 99.38%, macro-F1 99.06%, and weighted-F1 99.39% on 162 windows from 7 held-out experiments. This reproduces the repository's saved test result; it is not a new independent test set.

The recorded run measured graph-construction latency at p50 3.46 ms, p95 11.71 ms, and p99 13.90 ms for 162 held-out windows. This times only `build_window_graph`; CSV loading, feature cleanup, and window grouping are excluded. Single-graph model-forward latency on prebuilt normalized graphs was p50 0.436 ms, p95 1.042 ms, and p99 1.242 ms (810 measurements). Normalization, device transfer, and forward latency was p50 0.589 ms, p95 1.223 ms, and p99 1.560 ms. The measured sequential score rate was 1,977.63 graph windows/second, excluding capture, graph building, HTTP, queueing, and isolation. The offline builder and service builder produced zero node, edge, or topology mismatches across all 162 held-out windows when both received the same raw CSV features; maximum absolute edge-feature difference was below 0.000001. These are measurements of this local CPU run, not service-level or live-stream performance claims.

This run did not measure streaming throughput, command-delivery or enforcement latency, isolation success/false-isolation, containment, or propagation reduction. The test support remains uneven, including one RECONNAISSANCE window, so the aggregate score must be accompanied by per-class support and this limitation.

### Live HTTP Replay

With the FastAPI service running locally, run:

```powershell
.\.venv\Scripts\python.exe Custom\gnn-model\benchmark_temporal_gnn.py --live-api-url http://127.0.0.1:8001
```

The corrected run received successful health and prediction responses for 162 HTTP requests. Local HTTP round-trip latency was p50 3.81 ms, p95 4.66 ms, and p99 4.85 ms; sequential request throughput was 262.42 held-out windows/second. Dataset-replay accuracy was 99.38%, macro-F1 99.06%, and weighted-F1 99.39%; the live API agreed with offline inference on all 162 windows. Both paths made the same one error: a BENIGN window in the held-out set was classified as BRUTE_FORCE. The benchmark sends complete CSV-derived five-second windows through HTTP; it is not a live packet capture.

The agent now flushes five-second batches, emits window-level SSH/source-port counts, counts ICMP echo requests/replies, parses complete visible plaintext HTTP request lines, and sends the temporal `flow_duration` in seconds while preserving the legacy Top5 duration field in microseconds. Regression tests cover these transformations. Do not yet claim that real agent traffic has been validated against the training distribution: HTTP parsing cannot see encrypted or incomplete request lines, and actual capture behavior was not used in this replay. Re-run with authorized live traffic and report that experiment separately.

**Training-feature distribution caveat:** an audit of the saved 2,605-row training CSV found `ssh_connections` nonzero only on 169 lateral-movement rows, `unique_source_ports` nonzero only on 175 lateral-movement rows, HTTP fields nonzero only on 43 web-attack rows, and ICMP fields nonzero only on 109 DoS rows. The updated agent computes observable values for any captured class. Therefore, exact schema and same-row graph-builder parity do not prove class-conditional feature-distribution parity. Before deploying this checkpoint or claiming end-to-end live accuracy, regenerate these features uniformly from PCAPs for every class and retrain/evaluate a new checkpoint with the same extraction logic used at inference. The existing checkpoint was not overwritten.

## Required Runtime Metrics

For all latency measurements, use a monotonic clock, retain individual observations, report sample count and workload/hardware, and summarize p50, p95, p99, and mean. State whether timings include serialization, network, queueing, and database overhead. Avoid reporting only an average.

| Metric | Definition and recommended reporting | Measurement boundaries |
|---|---|---|
| Graph-construction latency | Time to turn the input flow/window into the graph representation consumed by the model. Report ms per graph/window and, where relevant, ms per flow; include graph size (nodes, edges, window duration). | Start when the complete input window is available; stop when features, node mapping, and edge tensors are ready. Report feature extraction and graph assembly separately if possible. |
| Model-inference latency | Time for the model forward pass. Report ms per flow/window by device, batch size, and graph size. | Start immediately before the model call; stop after logits/probabilities are ready. Keep preprocessing and API end-to-end latency separate. |
| End-to-end detection latency | Time from the timestamp of the first attack evidence available to the detector until an alert/decision is emitted. Report event-level median and tail latency. | Requires a consistent event start definition and synchronized event labels; distinguish flow-window waiting time from compute time. |
| Command-delivery latency | Time from isolation command creation to receipt by the agent. | Add a server-side `created_at` and agent-side `received_at`/ack timestamp keyed by command ID. Report polling delay separately from transport delay. |
| Isolation-enforcement latency | Time from detection/decision to independently verified traffic blocking. Also report decision-to-agent-receipt and agent-receipt-to-verified-block components. | End only after a probe or traffic observation confirms the target can no longer establish the prohibited connection; command return code alone is not verification. |
| Streaming throughput | Sustained flows/s and packets/s processed, plus bytes/s if useful. Report offered load and completed load, duration, batch/window settings, and peak versus stable rate. | Measure at input capture, aggregation, inference, and output separately. Include queue depth, dropped packets/flows, and whether backlog grows. |
| Isolation success rate | Successfully and independently verified isolations divided by valid isolation attempts. Report failures, timeouts, unsupported hosts, retries, and duplicate commands. | Define success as enforcement verified by a network probe, not merely command delivery or successful process exit. |
| False-isolation rate | Benign assets incorrectly isolated divided by benign assets evaluated; also report false isolations per benign host-hour for operational context. | Label ground truth before running the policy. Report numerator and denominator, not just a percentage. |
| False-isolation recovery time | Time from an incorrect isolation taking effect to verified restoration of legitimate connectivity. Report median/p95 and total benign host-minutes isolated. | Start at verified block; stop after a connectivity probe confirms recovery. This is distinct from false-isolation rate. |
| Containment success | Attack trials in which the designated objective or follow-on connection is prevented after isolation divided by attack trials where isolation was required. Report by attack type and topology. | Define the attack objective and success condition before the experiment; verify with traffic/host evidence. |
| Propagation reduction | Relative reduction in compromised nodes or successful lateral-movement edges with isolation versus the matched no-isolation baseline: `(baseline - isolated) / baseline * 100%`. Report absolute counts too. | Run matched scenarios with the same seed, topology, initial foothold, and attack schedule. If baseline propagation is zero, report the absolute difference instead of a percentage. |

### Throughput and Latency Interpretation

Report two different rates:

- **Offered rate:** generated or captured input flows per second.
- **Completed rate:** flows that received a final model decision per second.

A system is at steady state only when completed rate keeps up with offered rate without an increasing queue or unreported drops. Report latency under multiple offered loads, including the maximum stable throughput point. For GPU timing, synchronize the device around the timed operation; otherwise asynchronous execution can understate inference latency.

## Additional Model and System Metrics

### Detection quality

- Binary: precision, recall/detection rate, specificity, F1, false-positive rate, false-negative rate, ROC-AUC, and PR-AUC.
- Multiclass: per-class precision/recall/F1/support, macro-F1, weighted-F1, confusion matrix, and one-vs-rest PR-AUC where appropriate.
- Threshold behavior: threshold selected on validation data only; report validation method and test performance at the frozen threshold.
- Calibration: Brier score or expected calibration error, reliability plot, and confidence distribution. This matters when confidence or risk thresholds drive isolation.
- Operational alert burden: false alerts per host-hour/day and duplicate alerts per incident.
- Event-level detection: detection rate and time-to-detect by attack scenario, not only flow-level classification.

### Runtime and resilience

- CPU/GPU utilization, memory use, model load time, and peak memory against graph size and concurrency.
- API availability, request error/timeout rate, command retry rate, and recovery after backend/agent disconnection.
- Queue depth, queue wait time, dropped packet/flow rate, and flow aggregation delay.
- Scaling curves across nodes, edges, flow rate, batch size, and number of concurrent agents.

### Safety and deployment impact

- Isolation precision and recall at the asset/incident level.
- Legitimate service disruption: failed benign connection attempts and benign host-minutes isolated.
- Time to release/recover after a false positive or incident clearance.
- Enforcement coverage: fraction of managed endpoints that support and successfully apply the control.
- Policy overhead and collateral impact, including blocked legitimate traffic and duplicate/conflicting commands.

## Experimental Protocol for a Paper

1. **Freeze the task and labels.** Define attack event start/end, affected asset, containment objective, and what counts as a successful/false isolation before running tests.
2. **Use leakage-resistant splits.** Keep related flows, time windows, hosts, and attack runs together where possible. Prefer chronological or experiment/host-grouped holdouts for deployment claims. Fit preprocessing and thresholds on training/validation data only.
3. **Use matched baselines.** At minimum compare no automated response, the proposed GNN detector without isolation, and the full detector-plus-isolation workflow. For model contribution, compare against a suitable non-graph baseline using the same features and splits.
4. **Run controlled attack trials.** Repeat benign and attack scenarios across multiple seeds/topologies and report the number of independent runs. Measure propagation and containment from traffic/host observations, not model predictions alone.
5. **Benchmark progressively.** Test increasing graph sizes, offered flow rates, batch sizes, and concurrent agents. Include warm-up, sustained runs, and overload behavior.
6. **Report uncertainty and failures.** Provide confidence intervals (bootstrap or an appropriate repeated-trial method), raw denominators, missing/failed runs, hardware/software versions, and configuration. Do not hide false isolation or failed enforcement in an aggregate success score.
7. **Run ablations.** Remove temporal features, graph structure, risk-policy context, and automatic isolation one at a time to show which component changes detection, latency, or containment.

## Minimum Results Table for the Paper

At a minimum, the final evaluation should include:

- Detection: per-class precision/recall/F1/support, macro-F1, PR-AUC, false-positive rate, and event-level detection delay.
- Performance: graph-construction and inference latency (p50/p95/p99), end-to-end detection latency, sustained throughput, queue/drop rate, CPU/GPU and memory.
- Response: command-delivery and verified enforcement latency, isolation success rate, false-isolation rate, and false-isolation recovery time.
- Outcome: containment success, successful lateral-movement edges/compromised hosts, and propagation reduction against matched baselines.
- Reproducibility: independent trials, confidence intervals, data split protocol, model/config versions, and test environment.

## Instrumentation Priority

1. Add correlated timestamps for detection decision, command creation, agent receipt, enforcement result, and independent verification.
2. Add monotonic timers around graph preparation, model forward pass, API request, and flow aggregation; export per-observation data rather than only summary averages.
3. Add network probes or test traffic to verify isolation and release, and distinguish `requested`, `delivered`, `applied`, `verified`, and `failed` states.
4. Build a controlled workload harness that records offered/completed traffic, queue sizes, drops, resource use, attack outcomes, and benign disruption.
