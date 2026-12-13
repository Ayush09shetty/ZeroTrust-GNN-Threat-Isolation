# Passive acquisition and evidence import

This workspace does not generate attack traffic or approve labels. `sessions/` is initially empty; `incoming/` is for privately staged material. Use only authorized recordings and preserve original captures and independent evidence. Historical PCAPs already exist and are indexed in the verified transfer package. If a hash matches the historical inventory, attach evidence to its existing record rather than importing a second session. Hash matches do not detect overlapping captures, different viewpoints or replay; review provenance and packet/time overlap manually.

For a new passive capture, run the verified helper within the authorized monitor namespace after confirming interface coverage and privileges:

```bash
python3 '/home/ayush/Downloads/Dilip Code/zaso-vm-20261213-v1/Custom/gnn-retraining/capture.py' --interface "$MONITOR" --environment "$ENVIRONMENT_ID" --scenario "$DESCRIPTION" --seconds 300 --out '/home/ayush/Downloads/Dilip Code/gnn_review_bundle/acquisition/incoming'
```

This helper records raw PCAP, hash, requested/stop times, and tcpdump log. It does not generate traffic, record independent activity evidence, synchronize clocks, or supply window labels. Keep timed operator/controller/service logs, source/destination, actual packet bounds, topology, mirror, background traffic, time source and offset/uncertainty, capture drops, and authorization separately. If an operator later needs the local PCAP helper, use a local sudo prompt; do not transmit a password. Validate capture drop counts and window continuity. Missing information remains unknown, not zero.

To stage a new existing capture with independently produced evidence and capture log (review sources and keep all other relevant logs in secure storage):

```bash
python3 '/home/ayush/Downloads/Dilip Code/gnn_review_bundle/acquisition/import_evidence.py' --pcap '/path/to/original.pcap' --evidence '/path/to/original-evidence' --capture-log '/path/to/original-tcpdump.log' --environment 'stable-environment-id' --capture-point 'verified-monitor-interface' --scenario 'documented scenario'
```

The importer copies byte-for-byte into a unique unreviewed directory, hashes artifacts, rejects exact duplicates against the checked historical index and prior staged records and known benign copies, and probes PCAPs with the verified `windows_v1.py`. Probe errors remain visible and the import is not approved. Empty capture logs produce unknown drop counts and require review. The tool cannot verify authorization, ground truth, independence, full coverage or clock synchronization. It does not detect every duplicate or overlapping capture.

For `review.py`, a human must create a `sessions.json` in the reviewed data directory. Each approved session needs `id`, `environment`, `capture_point`, `scenario`, reviewer, role (`train`, `validation_a`, `validation_b`, `test`), PCAP and evidence paths/hashes, and `independent: true` only when supported. Each approved window needs epoch-aligned `start`, verified label, explicit `mixed`, source/target, clipped event interval and a precise evidence reference. The importer deliberately leaves these decisions empty; do not feed `import.json` directly to `review.py`. Store evidence separately from flow features and omit ambiguous windows. The training gate requires all six classes in all four roles.

## Import validation for the five requested attack categories

This passive workflow accepts recordings independently documented as reconnaissance, brute force, DoS, web attack or lateral movement, but a scenario description is never a label. Before staging, obtain separate original capture, timestamped activity evidence and capture log, plus authorization, service/controller evidence, topology and background records. The importer checks exact PCAP hashes against the historical inventory, readable original benign copy, the diversity v2 bundle, and prior imports. Missing, inaccessible, partial or alternate-view overlaps still require a manual provenance review.

After staging, validate normalized JSONL activity records containing `start_ns`, `end_ns`, `source`, `target`, and uppercase `protocol` and at least one separate service/controller log:

```bash
python3 '/home/ayush/Downloads/Dilip Code/gnn_review_bundle/acquisition/validate_import.py' '/absolute/path/to/acquisition/sessions/UUID' --events '/path/to/activity.jsonl' --service-log '/path/to/service.log'
```

The validator is read-only and reports hashes, event interval sanity, observed endpoint pairs, packet time bounds, capture-order regressions, available kernel drop counts and the shared extractor result. Event/endpoint checks are coarse and do not prove packets occurred inside each event interval. Service evidence is hashed and must be reviewed independently. It cannot verify a capture's authorization, labels, session independence, repeated views, background coverage or unknown drops; these remain manual checks. No category or window is approved by the tools. Preserve original evidence and import outputs; the validator's report may be redirected to a new file. Once a qualified reviewer has documented decisions, populate the verified review contract as described above, never use inferred scenario labels.
