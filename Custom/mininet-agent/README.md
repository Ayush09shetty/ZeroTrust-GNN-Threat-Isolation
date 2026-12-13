# Mininet traffic agent

This is an isolated copy of the project's agent, configured to capture IPv4 traffic only when both packet endpoints belong to the configured Mininet CIDR. It sends aggregated flow records to the existing Django `POST /api/network/traffic-logs` endpoint. It does not run device discovery or poll/execute backend commands.

## Configure

1. Start Mininet on the VM. The supplied config discovers all root-namespace switch ports matching `s1-eth*` through `s6-eth*`, covering both ZASO's basic (`s1`) and enterprise (`s2`–`s6`) topologies. It scopes traffic to the configured ZASO subnets (`10.0.0.0/24` and `10.10.10.0/24` through `10.10.50.0/24`). If your topology uses other names or CIDRs, edit `interfaces` and `capture_cidrs`, or set `MININET_AGENT_INTERFACES` and `MININET_AGENT_CIDR`.
2. Set `backend_url` to the main OS's address reachable from the VM, such as `http://192.168.1.20:8000`. `localhost` refers to the VM itself, not the main OS. The backend must listen on an address reachable from the VM (for Django development server, bind with `0.0.0.0`) and the main OS firewall must allow that port.
3. Supply a valid agent API key without putting it in source control:

   ```sh
   export MININET_AGENT_API_KEY='your-agent-api-key'
   export MININET_AGENT_BACKEND_URL='http://MAIN_OS_LAN_IP:8000'
   ```

   Optional overrides are `MININET_AGENT_CIDR` and comma-separated `MININET_AGENT_INTERFACES`.

## Run

From this directory, in the VM where Mininet and its switch interfaces exist:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
sudo -E .venv/bin/python main.py
```

Packet capture needs root or the appropriate `CAP_NET_RAW`/`CAP_NET_ADMIN` privileges. Generate traffic between Mininet hosts after the log says capture has started. The aggregator emits completed flows after inactivity and periodically posts them to the backend. Press Ctrl+C to flush active flows and stop.

If the VM cannot reach the main OS, adjust the VM networking mode or use a host-only/bridged address that both systems can reach. The capture CIDR check is applied before a packet enters flow aggregation, so traffic to the backend or other VM interfaces is not uploaded. Switch-interface patterns are expanded from `/sys/class/net` when the agent starts, so start the Mininet topology first.

## Publish the live Mininet graph

The GUI agent and this headless agent read the same VM configuration here, including backend URL and API key. `discovery_mode: "mininet"` selects the Mininet scanner in the GUI agent. In this mode, manual and periodic discovery publish the exported Mininet graph rather than running Nmap. Other GUI agent functions are unchanged. Run one agent instance at a time.

In your **already running `mininet>` prompt**, enter this single expression:

```text
py __import__('sys').path.insert(0, '/home/ayush/Downloads/Dilip Code/Custom/mininet-agent') or __import__('mininet_export').start(net)
```

This exports the real `net.hosts`, `net.switches`, `net.controllers`, and `net.links` immediately and every five seconds to `topology.json`. It does not modify the original ZASO scripts. Run it again after restarting Mininet. Node IDs are `mininet:<node-name>`; actual IP addresses are separate properties, including all router addresses. Link IDs include both endpoint interface names so parallel links remain distinct.

The agent publishes this snapshot every 15 seconds through authenticated `POST /api/network/topology/snapshot`. Start the headless agent as above, or restart the GUI agent to load its Mininet mode. The GUI now saves entered credentials into the same configuration file used by the publisher.

### Main-system backend deployment

Copy these updated files from the VM project into the corresponding paths of the backend running on your main system and restart that backend:

- `Application/Backend/network/views.py`
- `Application/Backend/network/mininet_topology.py` (new)

No migration is needed: the new ingestion uses Neo4j's `MininetNode` label and stores explicit node types. Publication requires an authenticated agent. The graph API prefers the Mininet graph when one exists; `GET /api/network/topology?source=mininet` explicitly selects it. Existing frontend graph code accepts the returned `id`, `name`, `type`, `val`, `source`, and `target` fields. Keep the frontend connected to the same backend configured in this VM; when hosted on the main system, its existing `/api` URL/proxy should point to that backend.

The legacy `/api/network/clear` endpoint runs `MATCH (n) DETACH DELETE n`, deleting all graph data. The Mininet scanner never calls it. Refreshing Mininet removes only stale `MininetNode` records and their topology relationships; ordinary devices remain stored.

### Verify end to end

1. Start/restart the updated main-system backend and keep its database running.
2. Run the export expression in the current Mininet prompt.
3. Start one agent with its valid API key. Look for `Published Mininet topology: ... nodes, ... links` in its log.
4. Query `http://<configured-backend>/api/network/topology?source=mininet`. Compare its node count and link count with these expressions in Mininet:

   ```text
   py len(net.hosts) + len(net.switches) + len(net.controllers)
   py len(net.links)
   links
   ```

5. Refresh `/graph` on the main system. It should show the named Mininet switches and hosts, and links matching `links` in Mininet.

Automated check: `python3 -m unittest discover -s Custom/mininet-agent/tests` from the project root. This checks stable IDs, switches without IPs, router IPs, and actual link endpoints. Live backend/browser verification still requires the deployment steps above.

## Authenticated topology refresh (VM side)

After upgrading this code, run the following once in the **existing** `mininet>` session. This reloads only the exporter; the running network continues unchanged:

```text
py __import__('sys').path.insert(0, '/home/ayush/Downloads/Dilip Code/Custom/mininet-agent') or __import__('importlib').reload(__import__('mininet_export')).start(net)
```

Then restart the VM agent to load the new scanner. Both the GUI agent's Mininet mode and the headless agent use the live refresh channel. The headless agent polls authenticated `/api/agent/commands`; the GUI agent routes refresh commands through its existing executor. Only one agent should run for this VM.

Host command contract (existing authenticated endpoints):

- `GET /api/agent/commands` returns a list, or `{"commands": [...]}`, containing `{"id": <unique ID>, "action": "refresh_topology"}`. `topology_refresh` and `refresh` aliases are accepted. An IP is not required for refresh.
- The agent sends signed, timestamped requests to the exporter in the Mininet process, which enumerates the current `net` object and replies with a signed snapshot. Requests expire after 30 seconds. Both processes read the same existing VM config API key (or environment override); restart the exporter if the key changes. No inbound VM HTTP endpoint is opened.
- The agent posts one atomic snapshot to `/api/network/topology/snapshot`: `{"nodes": [{"id": "pc1", "name": "pc1", "address": "10.10.10.11", "type": "pc"}], "links": [...]}`. IDs are exported node names, and links reuse those exact IDs; switches without IPs have an empty address. Button-triggered refreshes include the queued `refresh_request_id` (falling back to the command ID if no separate request ID is provided). Only HTTP 201 with `source: "mininet"` and matching integer `nodes`/`links` counts is accepted. The generic device and flow ingestion endpoints are never used for Mininet snapshots.
- Completion is reported to `POST /api/agent/commands/<id>/complete` as `{"completed": true}` only after the snapshot endpoint returns the validated 201 response. Failures report `{"completed": false}` and log the reason. In the existing backend this requeues the command. The host must enqueue refresh actions; this VM-only change does not create a host refresh button or change host command models.
- A shared filesystem lock prevents overlapping publishers across GUI/headless processes. Successful command IDs are persisted in `topology.commands.json`, scoped to backend URL, so repeated delivery or an agent restart does not republish a completed command. Failed commands can retry. The exporter also caches authenticated request IDs within its process.
- Every periodic/manual Mininet scan now requests a fresh live enumeration, rather than trusting an old JSON file. If the exporter is unavailable or uses a different key, refresh fails explicitly; it never falls back to Nmap. The snapshot file is replaced atomically. Global graph-clear is never called.

Run verification tests from the project root:

```sh
python3 -m unittest discover -s Custom/mininet-agent/tests
```

### VM verification on the running network

The live authenticated exporter request was exercised against the running Mininet process. Its fresh snapshot contained 25 nodes and 28 links. Both host ingestion endpoints acknowledged those counts, and all 25 stable node IDs and all 28 link endpoint pairs were found in the unfiltered host graph. Repeating publication did not increase its total of 50 nodes and 31 links. Five automated tests passed, covering live request enumeration, exact link publication, duplicate command handling across agent instances, authentication rejection, partial ingestion failure, and overlapping scan prevention.

The host's `?source=mininet` query returned an empty graph despite the Mininet IDs/links appearing in its unfiltered graph. This is a host-side filtering/scope issue; the VM publisher cannot correct host read behavior. Existing ordinary-subnet records were preserved. Restart a previously running VM agent after upgrading so its in-memory old scanner does not keep publishing legacy data. The host completion contract was verified with mocked commands; dispatching an actual host refresh still requires the host to enqueue a supported refresh action.


### Snapshot endpoint update

The current publisher supersedes the generic devices/flows publication described in earlier verification notes above. A live request to `POST /api/network/topology/snapshot` returned HTTP 201 with `source: "mininet"`, `nodes: 25`, and `links: 28`. Six tests cover snapshot payload/ID mapping, duplicate command handling, rejected unauthenticated exporter requests, response count mismatches, non-201 responses, and overlap protection. Restart only the agent after this update; the running Mininet exporter remains compatible.

## Mininet endpoint isolation and release

The agent polls the existing authenticated `GET /api/agent/commands` API. It handles `isolate` and `release` commands containing an integer `id` and endpoint `ip`, and reports `{"completed": true|false}` to `/api/agent/commands/<id>/complete`. The host alone decides when to enqueue commands; the VM agent has no automatic isolation policy.

Both headless and GUI Mininet mode route endpoint commands over the existing HMAC-authenticated request/reply channel into the process holding the live `net` object. Reload `mininet_export` in the existing Mininet CLI and restart the agent after upgrading. No Mininet network restart is required. The old Windows executor cannot handle endpoint commands in Mininet mode.

The runtime resolves the IP to exactly one host in `net.hosts`, checks that it is a private network namespace with one interface/link directly attached to a live Mininet switch, and confirms the requested address is currently assigned to that interface in the kernel. Unknown/non-Mininet IPs, root-namespace hosts, multi-interface routers/monitor infrastructure, and ambiguous addresses fail before rule mutation.

Isolation creates a dedicated `netdev` nftables table **inside that endpoint's namespace**, with an ownership comment and deterministic `mnagent_<host-name-hash>` name. Two base chains hook ingress and egress on the endpoint interface at priority -500, each with an unconditional drop rule. This blocks Ethernet traffic in both directions, including ARP, IPv4, and IPv6. The rules are installed in a single atomic JSON transaction. OVS flows, the VM firewall, other endpoint namespaces, and unrelated nftables tables are not modified.

Before reporting isolation success, the executor reads back the table and verifies ownership, interface, hooks, priority, policy, and both drop rules. Release verifies those same contents and deletes only the dedicated table, then verifies its absence. An already isolated endpoint is a verified no-op; an already released endpoint is a no-op. Unexpected additions/changes inside the owned table cause a failure instead of deleting potentially unrelated rules. Release removes only the agent's restrictions; pre-existing external restrictions remain.

Successful command IDs, actions, and IPs are persisted separately in `topology.endpoint-commands.json`. Duplicate commands are acknowledged without reapplying old isolation after a newer release; reuse of an ID with a different action/IP fails. Requests are serialized with topology refresh requests using thread and filesystem locks. Failures are reported as `completed: false`, without falsely claiming success. Logs include command ID, action, endpoint IP, and outcome; credentials are never logged. The request channel uses signatures and the existing API key, without changing `config.json`.

Runtime prerequisites: run the Mininet process and agent with the required privileges; install `nsenter`, `ip`, and nftables with netdev egress support (Linux 5.16+ and nftables 1.0.1+). The inspected VM has Linux 6.5 and nftables 1.0.9. No dependency was installed by this change. All external commands use argument arrays with no shell; nft rule batches are JSON on stdin.

Verification: `python3 -m unittest discover -s Custom/mininet-agent/tests` passes 17 tests, including isolate/release, duplicate operations and command IDs, unknown IPs, root/infrastructure rejection, live-IP mismatch, failed readback, ownership tampering, preservation of other endpoints/tables, and existing discovery/refresh behavior. These isolation tests use a mocked kernel. Live namespace/OVS presence and tool versions were inspected, but live rule installation/connectivity testing has not been performed. For a live test, enqueue isolate and release for a selected Mininet endpoint through the host backend, compare connectivity for that endpoint and an unaffected peer, and inspect completion status/logs after each operation. Do not bypass the command queue to exercise isolation.

### nftables 1.0.9 readback compatibility

The VM's nftables 1.0.9 JSON listing omits the `dev` field on netdev chains even though the text listing shows the correct device binding. When that field is missing, the executor now reads the same dedicated table with numeric priorities in text form and verifies an explicit `type filter hook ingress|egress device <exact-interface> priority -500; policy accept;` declaration. It never guesses an absent binding. Ownership tags and both drop rules still require exact JSON verification. A mismatched binding still blocks isolation/release acknowledgement and table deletion.

Reloading `mininet_export` now also loads the current isolation module when its new worker first handles an endpoint command. The compatibility fix does not change existing live rules. Tests pass: 19 total, including missing-device readback and wrong/missing text-binding regressions. The endpoint's live rule output was inspected; end-to-end connectivity remains a separate live check.

## Measured temporal payloads and duration units

The copied agent now exports `Flow Duration` as microseconds and `flow_duration` as seconds. `packets_per_sec`, `bytes_per_sec`, and CIC rate aliases divide by the observed duration in seconds. A zero-duration record omits undefined rate features and identifies them under `unavailable_features`; it does not invent a nonzero duration or a zero rate.

Capture observations are grouped into five-second tumbling windows relative to the first captured packet, using packet timestamps. Each window is sent as a separate `/api/network/traffic-logs` batch after its end plus a 250 ms arrival grace period; the worker checks at most once per second regardless of the older configured log interval. Long connections are segmented at the same boundaries. Direction remains consistent across windows. Both temporal and CIC directional packet/byte totals are exported and checked against measured frame counts/lengths. Counters use full captured Ethernet frame lengths, matching the PCAP frame-length convention. Rejected network uploads remain queued in memory; they are not persisted across process restarts.

Measured temporal counters include TCP SYN/ACK/FIN packets, ICMP echo requests/replies, observed HTTP/1 requests and GETs, distinct observed request methods, mean/max URI lengths, distinct initial SYNs to SSH port 22, and the cardinality of forward transport source ports (not the numeric source-port value). SSH initiation counts are observed starts, not proof of successful authentication. HTTP measurements reassemble bounded in-order TCP request headers on ports 80, 8000, 8008, 8080, and 8888 and suppress retransmitted request bytes. Partial headers, missing capture starts, gaps/out-of-order data, encrypted/unrecognized streams, chunked bodies, upgrades, and tunnels are explicitly unavailable rather than zero-filled. No-request URI summaries are defined as zero only for fully observed applicable traffic with no requests; actual missing data is omitted and explained. TCP/ICMP/port parsing failures are also reported as unavailable. No HTTP URIs or bodies are persisted in uploaded flow records.

Mirrored/routed packet deduplication now compares complete IP-packet contents normalized for TTL/checksum, and only suppresses observations on different interfaces within 50 ms. Distinct ICMP sequences and packets with different TCP acknowledgements/payloads are retained, as are repeated observations on the same interface. This is a bounded heuristic; unusually delayed mirrors can still be counted twice. The HTTP parser does not implement arbitrary TCP reordering or decryption and does not claim complete application visibility in those cases.

The traffic client logs the exact endpoint/status and host-returned `batch_prediction`, `predicted_alerts`, and validation details. An ingestion HTTP success does not imply correct classification. A benign three-ping verification returned HTTP 201, six packets / 588 bytes (three packets / 294 bytes each direction), duration 2.019756 seconds, three ICMP requests and three replies. The backend nevertheless predicted DOS (confidence 0.9927512407302856), created one predicted alert, and queued zero isolation commands. No duration-unit validation error was returned. This is a false positive on the stated benign test; no model weights or measured features were changed to force a class.

For benign-only live verification without command polling/isolation execution:

```sh
cd "/home/ayush/Downloads/Dilip Code/Custom/mininet-agent"
sudo python3 verify_benign.py --seconds 90
```

Stop the normal agent during this check. After `BENIGN VERIFICATION READY`, generate ordinary ping, HTTP, and DNS inside the existing Mininet. Responses and measured records are saved in `benign_validation.json`. The original ping-only result is preserved in `benign_ping_validation.json`.

Restart the updated normal agent afterward with `sudo python3 main.py` from this directory. The existing config and credentials are read without rewriting them. The normal command-polling policy is unchanged; the benign verifier does not poll commands or execute isolation.

### Final benign ping/HTTP/DNS verification

The completed second live verification uploaded four flows in one five-second window: ICMP, HTTP/TCP, and two DNS/UDP flows. All were accepted with HTTP 201 (`processed: 4`); no validation error was returned, and `unsent_batches` was zero. The response was `batch_prediction.predicted_class: RECONNAISSANCE`, confidence `0.8555135130882263`, `predicted_alerts: 1`, and `isolation_commands_queued: 0`. The operator generated only ordinary ping, an HTTP GET of `/`, and a DNS lookup. This classification is a false positive on that benign test.

The HTTP record measured 12 packets / 2122 bytes: six forward packets / 479 bytes and six backward packets / 1643 bytes. It contained two SYN flags, eleven ACK flags, two FIN flags, one HTTP request/GET, one unique method, and mean/max URI length one. The ICMP record contained three requests and three replies, six packets / 588 bytes. All four records passed independent checks that totals equal their forward/backward sums, microseconds and seconds agree to microsecond resolution, and rates equal totals divided by the observed duration in seconds. Unavailable-feature maps were empty for these fully observed applicable benign records. Positive SSH initiation measurement is covered by packet regression tests, not this HTTP/DNS/ping live test.

All 40 regression tests pass. New/updated VM files: `packet_capture/sniffer.py`, `packet_capture/measurements.py`, `flow_processor/aggregator.py`, `api_client/client.py`, `verify_benign.py`, temporal/expiry/response regression tests, and this README. No configuration, API credentials, host backend, model weights, attack generators, or isolation policy were changed during this payload fix.

### HTTP applicability for TCP control traffic and confirmed SSH

The capture parser no longer marks HTTP features missing simply because a TCP port is outside the HTTP service list. TCP control packets with no application payload have zero observed HTTP requests. This does not fill unknown application payloads with zeros. SSH applicability requires an observed complete SSH protocol-identification banner, including bounded reassembly when the banner is split across segments; port 22 alone is insufficient. Both directions of that confirmed connection are treated as outer SSH traffic, so observable outer HTTP request counts and the no-request URI summary are zero with `http_measurement_status: not_applicable_confirmed_ssh`. No inference is made about traffic carried inside SSH tunnels.

A banner observed later in the same flow/window can resolve earlier unknown TCP bytes when there were no HTTP events or HTTP parsing failures. Incomplete HTTP, unknown opaque TCP payloads without SSH evidence, and encrypted HTTPS remain unavailable and may correctly produce backend `needs_review`. Single-packet zero-duration records still omit undefined rates rather than fabricating them. Capturing an SSH session only after its banner has passed cannot establish protocol applicability: start the agent before ordinary test connections.

The applicability fix passes 44 regression tests, including control-packet zero counts, confirmed SSH plus opaque records, split SSH banners, port-22 traffic without protocol evidence, and preserved HTTPS unavailability. This specific fix has not yet been live-verified against the host inference endpoint. Restart only the VM agent (`sudo python3 main.py` in this directory) to load it. No Mininet/exporter restart is required.
