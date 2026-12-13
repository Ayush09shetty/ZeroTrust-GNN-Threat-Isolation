# Running traffic in the existing Mininet lab

The helper `lab_traffic.py` operates on the existing `net`; it does not start or stop Mininet or record dataset evidence. From the existing `mininet>` prompt, load it once (adjust the path if this project is elsewhere):

```python
py __import__('sys').path.insert(0, '/home/ayush/Downloads/Dilip Code/Custom/mininet-agent')
py lab_traffic = __import__('lab_traffic')
```

Run only in your authorized isolated lab. The helper checks that the target belongs to a different host in the running Mininet network. For the original enterprise topology:

```python
py lab_traffic.brute_force(net, profile='medium', duration=60)
py lab_traffic.dos(net, profile='medium', duration=60)
```

SSH profiles: `slow`, `medium`, `burst`; target defaults to `10.10.20.50`. DoS profiles: `low`, `medium`, `high`; target defaults to `10.10.20.10`. Both accept an optional `target='...'` only if that IP belongs to a host in the current Mininet network. Brute-force requires `sshpass` and `ssh`; DoS requires `ping`. Ctrl+C stops the helper's own process without stopping Mininet. These calls block the Mininet CLI until they finish. They do not prove classification correctness or provide dataset ground truth; use separate passive capture and activity evidence when needed.

The agent must be running with the lab interfaces and CIDRs. Its aggregator now emits long-lived flows after at most the configured expiry age rather than waiting for them to go idle; periodic polling and upload can add another interval of delay. The local backend Flows view now prefers `NetworkTrafficLog`, which includes `/api/network/traffic-logs` ingestion, over legacy `FlowLog` when both exist. To use these changes, update the corresponding files on the machine running each component and restart those components under your normal procedures. This project checkout does not update a separate main-machine backend automatically. If the frontend still shows no flows, check the agent log for capture interfaces, authentication and accepted traffic, check the backend ingestion response and the frontend API address/filters. No live end-to-end check has been performed.
