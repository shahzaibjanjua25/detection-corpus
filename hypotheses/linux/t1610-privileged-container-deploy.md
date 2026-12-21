# Hypothesis: T1610 - Linux Privileged Container Deployed

- **Rule:** `proc_creation_lnx_privileged_container_deploy`
- **Rule id:** `d0ef2904-6012-091e-1a9d-1705a9548c0e`
- **Technique:** T1610 - Deploy Container
- **Authored:** 2024-04-08 (Linux curated series, rule #40)

## Statement
An adversary with the ability to run containers - through a compromised CI
account, an exposed Docker API, or orchestrator permissions - does not need a
container escape. They can simply ask for a container that has no isolation,
mount the host filesystem, and act as root on the node.

## Observable
A process_creation event invoking a container runtime CLI with a run or
create verb and at least one isolation-dissolving flag or a host filesystem
bind mount, outside orchestrator-initiated activity.

## Telemetry prerequisite
process_creation with full command line. This rule covers CLI-driven
deployment only. The orchestrator path - a privileged pod created through the
Kubernetes API - produces no host CLI invocation at all and is covered by
Kubernetes audit logs and by admission control.

Admission control is the far stronger control and should be the primary
recommendation: Pod Security Admission at the restricted or baseline level, or
an OPA/Kyverno policy, prevents the privileged pod from ever being created
rather than alerting after it runs. A fleet with enforcing admission control
needs this rule only for the plain-Docker and direct-runtime cases.

## Why it beats alerting on the alternative
Detecting what the privileged container then does is detecting host-level
activity with no indication that it originated from a container deployment.
The deployment command carries the full intent - the flags say exactly what
isolation was given up - and names the actor.

## Known blind spots
1. Privileged pods created through the Kubernetes API, which this rule cannot
      see. This is the dominant deployment path in any Kubernetes estate, making
      admission control and audit logs the primary coverage and this rule the
      secondary. The gap is structural, not a tuning problem.
2. Containers launched by a compose file or systemd unit whose flags are in a
      configuration file rather than argv.
3. Dangerous configurations that are not in the enumerated flag list - a
      mounted /dev/mem, a custom seccomp profile that permits everything, or
      capabilities added through a config file.
4. The rule cannot distinguish a read-only host mount from a read-write one,
      so some alerts are lower risk than others.
