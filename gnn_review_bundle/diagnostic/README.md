# Isolated benign diagnostic — manual execution

The diagnostic creates uniquely named Mininet namespaces and a single new OVS bridge, private HTTP/DNS processes, and an OVS mirror on that bridge only. It uses IP range 198.18.73.0/24 inside the new network. It does not edit accounts, existing bridges, mirrors, service configuration, the original topology or historical captures. Outputs are in a new UUID directory in `diagnostic/runs`, never in reviewed sessions. No attack or dataset labels are generated. Cleanup targets the Mininet objects it creates; abrupt process termination can leave its uniquely named bridge behind. Never run `mn -c`, which could remove unrelated Mininet resources. Review any residual diagnostic resources before manual removal.

Before running: ensure Windows and guest clocks are independently checked as described in `CLOCK_INSTRUCTIONS.md`. Check that the installed `mininet`, `ovs-vsctl`, `dnsmasq`, `tcpdump`, `curl`, `dig`, `ping`, Python and Scapy are usable by the root Python environment, and that OVS is running. This script starts ephemeral diagnostic services and a short passive capture; it does not start the enterprise topology. Review it before running. From the VM terminal:

```sh
cd '/home/ayush/Downloads/Dilip Code/gnn_review_bundle'
sudo python3 diagnostic/run_diagnostic.py
```

Enter the sudo password only into the local terminal prompt. The script prints the new run directory. After it finishes, substitute that exact path below. Run validation as root only if needed to read its private output:

```sh
sudo python3 diagnostic/validate_diagnostic.py '/absolute/path/to/gnn_review_bundle/diagnostic/runs/UUID'
```

The validation file includes tcpdump statistics, PCAP hash comparison, observed direction counts, ICMP duplicate indicators and shared-window parsing. Inspect actual ICMP request/reply counts, HTTP and DNS activity outputs, duplicate indicators, drops and extractor errors. A zero drop report is not proof of complete mirror coverage, and ICMP duplicate checks alone do not prove absence of all duplicates. Compare packet timestamps with a separately verified UTC clock. This isolated mirror validates its own feed only; it does not establish that any enterprise monitor feed has equivalent coverage. Preserve logs and hash the resulting run directory after review. Never add diagnostic data to training or session manifests.
