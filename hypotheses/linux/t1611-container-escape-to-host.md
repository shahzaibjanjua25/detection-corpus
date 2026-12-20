# Hypothesis: T1611 - Linux Container Escape to Host

- **Rule:** `proc_creation_lnx_container_escape_to_host`
- **Rule id:** `4bce94b9-b79f-7e6d-f616-d547d20aa14f`
- **Technique:** T1611 - Escape to Host
- **Authored:** 2024-04-07 (Linux curated series, rule #39)

## Statement
An adversary who compromises a container has limited value until they reach the
host, and the ways to do that are well enumerated and few: enter the host's
namespaces, drive the runtime socket, chroot onto a host mount, abuse cgroup
release_agent, or overwrite the runtime binary. Each requires a specific,
recognisable command.

## Observable
A process_creation event inside a container invoking nsenter against PID 1,
referencing a container runtime socket, writing cgroup release_agent,
chrooting onto a host mount, or targeting the runtime binary through
/proc/self/exe.

## Telemetry prerequisite
process_creation with full command line and container attribution. Container
attribution matters even more here than in the discovery rule: nsenter run by a
node agent on the host is routine, and the same command from inside a workload
container is an escape. Without attribution the rule's precision collapses.

The structural controls that matter more than this detection, and which should
be recommended alongside it, are: not mounting the runtime socket into
workloads, running workloads as non-root with no added capabilities,
cgroup v2 (which removes the release_agent path entirely), and a seccomp or
AppArmor profile that denies the relevant syscalls. A fleet with those in place
has largely eliminated the technique, and this rule becomes a check that the
controls hold rather than the primary defence.

## Why it beats alerting on the alternative
Detecting the post-escape activity means detecting a host compromise after the
fact, with no indication it came from a container. The escape command is the
boundary crossing itself and is the last point at which the blast radius is
still one workload.

## Known blind spots
1. Kernel exploitation for escape (Dirty Pipe, Dirty COW, kernel LPEs reached
      from a container), which involves no distinctive command line and is
      covered only by kernel-level or behavioural detection.
2. Escapes via a mounted host filesystem path that the adversary writes to
      directly, with no chroot - covered partly by file_event rules on host paths
      if the sensor sees the container's writes.
3. Sensors lacking container attribution, where the node-agent exclusions
      required to make the rule usable will also hide a genuine escape from a
      container running a similarly named process.
4. cgroup v2 estates where the release_agent branch is dead code - harmless,
      but it should not be mistaken for coverage.
