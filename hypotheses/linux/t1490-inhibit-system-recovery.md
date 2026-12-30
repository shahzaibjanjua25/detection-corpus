# Hypothesis: T1490 - Linux Backup and Recovery Capability Destroyed

- **Rule:** `proc_creation_lnx_inhibit_system_recovery`
- **Rule id:** `bf913e5a-442a-cb66-fdb9-901e9fd5ac6a`
- **Technique:** T1490 - Inhibit System Recovery
- **Authored:** 2024-04-17 (Linux curated series, rule #49)

## Statement
An adversary intending to encrypt or destroy data must first remove the victim's
ability to recover cheaply, because a restorable snapshot makes the entire
operation pointless. Snapshot and repository destruction therefore reliably
precedes impact, and the window between the two is often minutes - which makes
this one of the highest-value detections in the impact phase.

## Observable
A process_creation event deleting snapshots, destroying or force-pruning a
backup repository, or wiping a backup path, outside scheduled retention
activity.

## Telemetry prerequisite
process_creation with full command line. Two companions that matter
disproportionately here:

Off-host and immutable backups. A backup the host cannot delete cannot be
destroyed by a host-level adversary, which converts this technique from a
successful attack step into a failed one. Where repositories support append-only
or immutable modes, enabling them is worth more than any detection, and should
be the primary recommendation accompanying this rule.

Backup-side telemetry. The backup system's own logs record repository
deletions, including those performed by a stolen credential from off-host,
which this rule cannot see at all.

## Why it beats alerting on the alternative
Detecting the encryption itself is detecting the incident after the data is
already gone. Snapshot destruction is the last reliable warning, and because it
is both specific and rare, it can justify an immediate automated response -
isolating the host - in a way that few other signals can.

## Known blind spots
1. Repository deletion performed off-host with stolen credentials, against cloud
      object storage or a backup server. Entirely outside this rule's scope and
      covered only by backup-side and cloud audit telemetry.
2. Snapshot deletion through a storage array or hypervisor API rather than on
      the host.
3. Destruction by a compiled binary issuing the relevant ioctls or unlink calls
      directly.
4. Backup paths outside the enumerated list, which must be extended with the
      fleet's actual backup mount points at deployment time.
5. Quiet corruption of backups over time rather than deletion, which produces
      no destructive command at all and is detected only by restore testing.
