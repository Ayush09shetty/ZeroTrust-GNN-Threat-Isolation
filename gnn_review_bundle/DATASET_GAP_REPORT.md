# Dataset acquisition gap report

Date: 2026-12-13. The main machine has received and audited the ten new benign sessions; this report does not re-audit or reproduce them. Their main-machine review decisions have not been supplied here. No attack traffic was generated.

## Existing historical attack-category recordings

These are inventory categories only, not verified ground-truth labels or proof of authorized independent sessions. The 38 historical PCAPs match the transferred `context/PCAPS.sha256`. Per-file hashes and first/last packet epoch timestamps are in `zaso-vm-20261213-v1/Custom/gnn-retraining/data/inventory.csv`; timestamps describe capture packets, not verified activity times or UTC accuracy. Filename-to-metadata links and review status are in `zaso-vm-20261213-v1/context/recordings.csv`. The 25 metadata entries provide local start/end strings, approximate source/destination, activity and identifiers, but no timezone offset. `experiments_backup.csv` is not independent corroboration.

| Directory category | Existing PCAPs | Filename-linked metadata | Independently documented and verified |
|---|---:|---:|---:|
| RECONNAISSANCE | 7 | 0 | 0 confirmed |
| BRUTE_FORCE | 6 | 5 | 0 confirmed |
| DOS | 9 | 9 | 0 confirmed |
| WEB_ATTACK | 4 | 4 | 0 confirmed |
| LATERAL_MOVEMENT | 7 | 7 | 0 confirmed |

Metadata for the 25 linked files includes claimed endpoints and scenario descriptions, not verified window-level evidence. File counts do not establish unique runs: e.g. an extra brute-force capture may overlap a named capture. No recording-specific independently corroborated activity/controller or service logs, authoritative UTC offset, capture point verification, background-traffic schedules, packet-drop statistics, or verified independent session identities were located. Unknown is not zero. Original activity logs, complete capture logs, topology/mirror and authorization records should be sought; if absent, obtain separately authorized, evidence-backed recordings for each category. No historical PCAP is automatically approved.

## Remaining acquisition requirements

* Obtain enough independent, documented sessions of each of the five attack categories for train, validation_a, validation_b and test; record evidence for exact windows, including benign background and ambiguous intervals. The correct quantity depends on desired statistical precision and scenario coverage; one run per role is only a minimum and insufficient for reliable generalization.
* A reviewed window must have verified activity time and endpoints, packet corroboration, reviewer, label and exact evidence reference. Assess competing/overlapping activity; omit ambiguous windows. Capture loss, unobserved protocols, host clock offset and availability remain explicit.
* The 10 benign runs are from a single VM/topology with automated web clients. Obtain additional independent benign runs with real interactive browsing, varied services, host layouts, load and concurrent authorized background traffic; see `acquisition/plans/BENIGN_DIVERSITY_PLAN.md`.
* The prior benign collector had `--log-queries` but all ten copied `dns.log` files are empty. Future DNS sessions need an explicit destination and a harmless-query verification. `--log-queries --log-facility=-` passed the installed dnsmasq syntax check; end-to-end logging is not yet verified.
* Do not duplicate PCAPs or split overlapping views of the same run across roles. Compare hashes, packet/time overlap, topology and run metadata; exact hash checks alone are insufficient.
* A separately hosted isolated VM or physical lab is a proposed held-out environment; none has been verified available. Different names on the same VM do not establish independent environment. See `acquisition/plans/FINAL_EVALUATION_ENVIRONMENT.md`.
* Historical local time strings have no offset. Earlier VM synchronization was unverified; for new evidence record wall/monotonic time and actual measured UTC offset and uncertainty when possible. Do not infer accuracy from RTC or wall/monotonic consistency.

## Prepared workspace

`acquisition/README.md` documents passive capture using the verified helper, evidence provenance, and the verified `windows_v1.py` and `review.py` contract. `acquisition/import_evidence.py` stages new captures and separate evidence, hashes artifacts, rejects known exact duplicates, and generates an unreviewed extraction probe. It cannot validate authorization, independence, ground truth, or full capture quality. The duplicate-detection check was tested against a historical PCAP and rejected it without creating a session. No recording, label, model or running service was changed.
