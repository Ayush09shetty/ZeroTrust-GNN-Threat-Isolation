# Clock verification

Observed 2026-12-13 09:51:33 UTC as reported by this VM; accuracy against independent UTC is unknown.

- PASS — Local timezone is Asia/Kolkata, UTC+05:30; `timedatectl` reports RTC configured as UTC.
- FAIL — `timedatectl`: system clock synchronized `no`, NTP service `inactive`; `timedatectl timesync-status`: zero packets, no active server.
- UNVERIFIED — Independent UTC offset: no trusted external time measurement was obtained. At the observation the system showed 09:51:33 UTC and RTC 09:49:29; approximately 124 seconds difference is system-minus-RTC, not a measured UTC error. RTC accuracy is unknown.
- PASS — `systemd-timesyncd` is installed and enabled but inactive; `chronyc` and `ntpq` were not found.
- PASS — VirtualBox guest utilities service and VBoxService are running. UNVERIFIED — whether VirtualBox host-to-guest time synchronization is enabled and the host clock accuracy. VBoxControl could not contact the host from this execution context.
- UNVERIFIED — Conflict between host synchronization and NTP: NTP is currently inactive, but whether VBoxService adjusts the clock is unknown. Choose one verified authoritative mechanism or configure them compatibly after inspecting host-side settings. `systemd-timesyncd` is a candidate, contingent on guest/host policy and reachable time source; no persistent settings were changed.
- UNVERIFIED — Offset and clock stability before/after capture. Synchronization source, actual offset and evidence must be recorded before collection. User approval is required before persistent clock settings are changed.
