# Proposed benign session plan — not started

Before any run, confirm an authorized lab, synchronized clocks, monitor feed, capture access, live services, evidence retention and separate environment identifiers. Use independent runs with non-overlapping times. Log each activity and background process start/end in UTC, host, destination, command or application, result and relevant service logs. Store evidence and hashes alongside each resulting UUID. Capture a PCAP through the verified passive helper, and record tcpdump drop statistics and PCAP bounds. Do not pre-approve any window as benign.

| Run | Intended activity | Variation and evidence |
|---|---|---|
| B01 | Ordinary browsing and application requests | User PC to web/API services; include page/API logs and low-rate DNS/ICMP background |
| B02 | Automated legitimate web activity | Different PC and service combination, moderate rate, documented authorized polling and concurrent ordinary browsing |
| B03 | DNS and ICMP with ordinary service use | Different hosts and query/echo rates, DNS logs and concurrent web requests |
| B04 | Authorized file transfer and ordinary service use | Different endpoints and transfer sizes, transfer/server logs and concurrent DNS/web traffic |
| B05 | Authorized health checks | Document targets, schedule and tool; vary check types and rates while background services are in use |
| B06 | Mixed normal workload | Concurrent browsing, transfers, DNS, ICMP and checks with different host/service combinations and higher but normal volume |
| B07–B12 | Repeat varied workloads as independent runs | Change hosts, schedules, volume and combinations, with independent evidence and no overlapping captures |

These are scenario proposals, not guaranteed labels or a sufficient sample-size claim. Record actual endpoints and workloads after execution. Obtain more independent runs per scenario as feasible. Assign independent runs to train, validation_a, validation_b and test before model tuning; keep related captures in one pool, ideally reserve a separate environment for final testing, and maintain a session-level partition ledger. The packaged reviewer also requires all six classes in each pool; benign sessions alone cannot satisfy that gate.

## After readiness checks and approval to start

Run the package helper once per independent run inside the authorized monitor namespace, with the actual observed interface and a stable environment ID. This is a template only; do not run until the prerequisites are met:

```sh
python3 '/home/ayush/Downloads/Dilip Code/zaso-vm-20261213-v1/Custom/gnn-retraining/capture.py' --interface "$MONITOR_INTERFACE" --environment "$ENVIRONMENT_ID" --scenario "$SCENARIO" --seconds 300 --out '/home/ayush/Downloads/Dilip Code/gnn_review_bundle/sessions'
```

The helper does not generate traffic, create activity or service logs, prove synchronization, establish independence, or provide verified window labels. Preserve those separately, verify capture completion and evidence before using the review workflow. Generate the bundle checksum manifest after evidence collection and final review; no session records or hashes are fabricated in preparation.
