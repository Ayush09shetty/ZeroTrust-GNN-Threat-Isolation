# Diagnostic capture validation

- UNVERIFIED — Capture permissions in the Mininet monitor namespace; that namespace has not been confirmed live and administrative access is not available non-interactively.
- UNVERIFIED — Diagnostic PCAP, packet visibility, both directions, duplicate observations, protocol coverage and packet-drop counts. No diagnostic capture or traffic was started; no packet loss value is assumed.
- UNVERIFIED — Timestamp consistency and offset against independent UTC; clock synchronization remains unresolved.
- UNVERIFIED — Suitability of any feed for consistent dataset collection. A future separately identified diagnostic should use the verified `capture.py`, record its tcpdump log and UUID, and use `windows_v1.py` to inspect supported packet/window behavior. Compare known benign request/reply counts and sequence identifiers at a single feed; inspect drops and PCAP bounds. Keep diagnostic PCAP and logs outside dataset sessions and never use it as an independent training example.

## Diagnostic result supplied by operator

For run `5fe04598-2b55-499e-97e6-f9a948f6baef` (capture UUID `0717a42a-a04c-48d6-b7e4-eaed3169943d`), the operator ran the validator as root and provided its output. This is operator-supplied evidence; the private PCAP was not independently readable in this session.

- PASS — Helper recorded 30 packets on `zm510a61-eth0`; computed SHA-256 `d49d9955265d8b1dcad22d44face0168a87f88834c9a26b6a4cb1e68b0ebdab2` matched capture metadata.
- PASS — Observed nine IPv4 packets in each direction, including two ICMP requests and two replies, 12 TCP and two UDP packets; three diagnostic activity commands returned zero. HTTP response content and DNS answers were not independently examined in this session.
- PASS — No duplicate ICMP identifiers were reported and tcpdump reported zero kernel drops of 30 packets received by its filter. UNVERIFIED — duplication of other packet types, loss outside the kernel capture counter, and coverage under load.
- PASS — No recorded timestamp regressions; shared `windows_v1.py` parsed 18 supported packets and one complete nonempty window without error. UNVERIFIED — absolute UTC accuracy and full capture boundary precision. The remaining 12 packets are outside the supported packet count and need not be labeled.
- UNVERIFIED — Enterprise topology mirror coverage and its suitability for production dataset collection: this result is confined to the isolated diagnostic bridge and cannot establish equivalence.

The diagnostic recording remains excluded from all reviewed dataset sessions. No labels assigned.
