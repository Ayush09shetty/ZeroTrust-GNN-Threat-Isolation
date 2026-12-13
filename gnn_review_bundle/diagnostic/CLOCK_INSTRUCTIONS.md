# Guest clock: choose one source before capture

Observed on this VM: VBoxService is active; its help says host time sync is enabled by default, and the installed `virtualbox-guest-utils.service` declares `Conflicts=systemd-timesyncd.service`. An active service alone does not prove host sync is working. The Windows host had about 3.54 seconds discrepancy and is being corrected. Do not enable both services or assume the guest RTC is accurate.

Recommended path: finish synchronizing the Windows host to a trusted source, verify its measured offset, then keep VirtualBox host-to-guest time sync as the sole guest mechanism. On the Windows host inspect the VM's VirtualBox timesync settings and confirm they allow host synchronization; no setting has been changed by this task. Do not stop guest utilities or change guest NTP until the host configuration is understood. If policy instead requires guest NTP, have an administrator design and approve a persistent configuration that disables competing host-to-guest adjustments while maintaining necessary guest functions; on this installation the service conflict must also be resolved deliberately. No such change has been approved or applied here.

After Windows synchronization and before/after diagnostics, in the guest run:

```sh
date -u '+%Y-%m-%dT%H:%M:%S.%NZ'
timedatectl status
systemctl is-active virtualbox-guest-utils systemd-timesyncd
```

Compare guest UTC against a trusted independent time measurement that reports numerical offset (for example an approved time-monitoring tool/server), record source, uncertainty, offset and UTC measurement time in the diagnostic evidence. `timedatectl` can report NTP unsynchronized even when VirtualBox synchronizes from its host; its status alone does not measure host sync. Host and guest clock readings or RTC difference alone are not an independent offset measurement. Do not collect dataset sessions until offset and stability meet your chosen documented tolerance.
