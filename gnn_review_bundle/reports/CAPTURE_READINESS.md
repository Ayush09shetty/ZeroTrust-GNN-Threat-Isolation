# Capture readiness — 2026-12-13

Status: NOT READY. No traffic generated, capture started, labels assigned, services changed or historical files copied. This is an observation, not a session record.

## Environment observed

Project: `/home/ayush/Downloads/Dilip Code`. Verified package: `zaso-vm-20261213-v1`; historical recordings: `Custom/zaso-dataset/captures`. Historical captures remain unreviewed. The package's `sessions.json` remains empty.

Host reports Kali Linux, Mininet 2.3.0, Python 3.13.2, tcpdump 4.99.6, Scapy 2.5.0 and approximately 23 GB free. `curl`, `dig`, `ping`, `ssh`, `scp` and `capinfos` exist on the host; availability inside Mininet namespaces and target service readiness are unverified.

At 2026-12-13 09:48:15 UTC, timedatectl reported Asia/Kolkata (UTC+05:30), `System clock synchronized: no` and `NTP service: inactive`. RTC reported approximately two minutes behind the system clock; neither establishes actual UTC error. Resolve and document synchronization externally before evidence collection, then record the synchronization source, offset and time. Do not assume the local timezone applies to historical captures.

Read-only host enumeration found `lo`, `eth0`, `ovs-system` and bridges `s2`–`s6`; the bridges and `ovs-system` were down. No `monitor-eth*` appeared in the host capture-interface list. The root-owned `ovs-vswitchd` was present, but no `mnexec` process was visible in the process listing. A saved topology snapshot contains 25 nodes and 28 links, last modified 2026-12-13 00:08:20 IST; it is not current-state proof. Check the intended Mininet namespace and mirrors directly when available. Do not start or reconfigure them as part of this preparation.

The topology source defines a monitor namespace with `monitor-eth1` users, `monitor-eth2` servers, `monitor-eth3` DMZ and `monitor-eth4` attack segment. These are distinct views, not necessarily full-network coverage. Multiple mirrored views of one run are correlated, can duplicate packets and must not become separate sessions or cross partitions. The verified workspace's packet contract expects a single feed per session. Before choosing a common capture point, verify visibility of both directions, host/service coverage, link type and absence of duplicated traffic; use the same collection design across classes where possible.

The current user is `ayush`; tcpdump has no file capabilities. `dumpcap` has capabilities on disk but is not executable by the observed user/group. The sandbox cannot enumerate interfaces or access capture; host `tcpdump -D` outside it enumerated root namespace only. Permission to capture in the monitor namespace has not been demonstrated. Use authorized least-privilege namespace access and validate permissions before collecting; do not use host `any` as a substitute for a validated monitor feed.

## Passive capture and evidence

Use the verified package's `Custom/gnn-retraining/capture.py` in the selected monitor namespace. It creates a UUID directory, `traffic.pcap`, `capture.json` and `tcpdump.txt`; the JSON records process-request and stop times in Unix nanoseconds, interface, environment, scenario, return code and SHA-256. Those process bounds are not verified packet-start/end times. tcpdump's log must be reviewed for received/dropped counts and errors; missing counters mean unknown, not zero. Inspect PCAP packet bounds, link type, integrity and truncated packets using capinfos. Cross-check UTC timestamps against independently timestamped workload and service records. Record monitor/mirror configuration, clock status, endpoints, background activity, packet loss and capture quality separately. A session UUID is not evidence of independence.

Use the same package's `windows_v1.py` only after capture to inspect supported packets and complete five-second windows. It does not validate labels. Its supported contract excludes unsupported protocols, fragmented or incomplete packets and partial boundary windows. Validate review and evidence manually under the packaged README; never infer benign labels from a filename or a planned workload.

The existing agent's inactive-flow aggregation and capture definitions differ from the new packet-window contract; do not treat its flow output as equivalent to shared extraction. Do not alter it or deploy the new model.

## Outstanding evidence and attack recordings

All 38 historical PCAPs remain unreviewed. There are 25 approximate metadata references without UTC offsets and no reviewed windows. For each of reconnaissance, brute force, DoS, web attack and lateral movement, obtain independently documented, authorized recordings with source/target, environment and monitor details, synchronized activity and service logs, bounded events and outcomes, concurrent traffic, and capture loss statistics. Review enough independent sessions for train, validation_a, validation_b and final test. Do not create attacks in this task. Historical recordings may be considered only if original evidence and independence are established; otherwise acquire appropriate authorized evidence separately.
