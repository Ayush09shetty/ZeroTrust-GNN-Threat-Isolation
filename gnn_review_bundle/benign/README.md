# Isolated benign collection

`collect.py` is a locally prepared collector based on the separately tested diagnostic topology. It runs ten independently started isolated Mininet networks, each with a unique OVS bridge and namespaces, four clients, a private HTTP/DNS server and a mirror, and an approximately five-minute capture. Workload schedules are newly randomized. All sessions share the same VM, software and network design: independent starts do not establish independence across environments or realism equivalent to enterprise traffic. The HTTP file-transfer scenario uses a locally generated 256 KiB payload.

The VM wall clock is not independently synchronized. Wall and monotonic event timestamps and periodic clock samples are recorded; their offset spread flags a possible jump but cannot establish UTC accuracy. Events are activity evidence, not labels. Captures and pilot windows remain unreviewed. The pilot finds coarse event overlaps only; human review must check actual packet times, service logs, completeness, clock consistency and the entire window including background traffic. `windows_v1.py` is used unmodified. Zero kernel drops do not establish absence of other losses. HTTP server traffic is synthetic automated traffic, not a human browser.

Run in a VM terminal with Mininet, OVS, dnsmasq, tcpdump, curl, dig, ping and Python/Scapy installed. About 50 minutes plus startup and processing are required. The command creates a unique `collection-UUID` below this directory. Do not run the enterprise topology or `mn -c`; the collector stops only its own Mininet objects. Abrupt interruption may leave those unique objects and incomplete evidence. Review before removal. No passwords or credentials are stored.

```bash
cd '/home/ayush/Downloads/Dilip Code/gnn_review_bundle'
sudo python3 benign/collect.py
```

Each run has environment metadata, fresh content, service and capture logs, a nested capture UUID directory containing the original PCAP, capture metadata, events and pilot candidates, clock samples, summary and SHA256SUMS. The collection summary is updated after each session; failed sessions are listed and are not replaced with duplicated traffic. The collector records failures rather than asserting readiness. Capture and activity need to be reviewed before inclusion in a dataset. This does not populate reviewed sessions or make train/validation/test assignments.
