# Hypothesis: T1620 - Linux Fileless Execution via memfd_create

- **Rule:** `proc_creation_lnx_memfd_fileless_execution`
- **Rule id:** `cdcaf137-1686-e5d0-461b-75a855cf374b`
- **Technique:** T1620 - Reflective Code Loading
- **Authored:** 2024-03-29 (Linux curated series, rule #30)

## Statement
An adversary who expects disk-based controls - file integrity monitoring,
on-write antivirus, YARA sweeps, execution allowlisting by path - will load
their payload into an anonymous memory file and execute it from there. The
payload never touches a filesystem, so every disk-oriented control is bypassed
while the process itself runs normally.

## Observable
A process_creation event whose Image is a memfd path or a deleted-file path,
or an interpreter executing a /proc/self/fd or /dev/fd target.

## Telemetry prerequisite
process_creation reporting the resolved executable path. This rule depends
entirely on the sensor reporting the memfd path rather than resolving it to
something else or reporting it as empty - that varies between Sysmon for
Linux, Falco and commercial EDR, so it must be verified before deployment
rather than assumed.

The syscall-level alternative, which does not depend on how the sensor
reports Image:

    -a always,exit -F arch=b64 -S memfd_create -k memfd

This fires on every memfd creation, including the many legitimate ones, so it
is a hunting input rather than an alert. The high-fidelity version is
memfd_create followed by an execve whose path is under /proc/self/fd within
the same process - a correlation that belongs in the backend.

## Why it beats alerting on the alternative
Alerting on the absence of a file on disk is not something a detection can
express. The memfd path in the process's own metadata is the one place the
technique announces itself, and it is present for the lifetime of the
process.

## Known blind spots
1. Sensors that resolve or blank the memfd path produce no match at all. This
      is the primary deployment risk and is the first promotion gate.
2. Reflective loading entirely inside an existing process (dlopen from a
      memory buffer, shellcode injected into a running process) creates no new
      process and so no process_creation event - that is the T1055 ptrace rule's
      territory.
3. Execution from a deleted file on disk (open, unlink, execute via
      /proc/self/fd) is caught by the deleted-path branch only if the sensor
      reports the ' (deleted)' suffix.
4. memfd use inside a container where the host sensor does not see the
      container's process metadata.
