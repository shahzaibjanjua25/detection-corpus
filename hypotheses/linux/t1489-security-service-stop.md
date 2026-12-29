# Hypothesis: T1489 - Linux Security and Logging Services Stopped

- **Rule:** `proc_creation_lnx_security_service_stop`
- **Rule id:** `ebd174b8-3b90-1689-fa79-ba28c31c2034`
- **Technique:** T1489 - Service Stop
- **Authored:** 2024-04-16 (Linux curated series, rule #48)

## Statement
An adversary preparing a destructive or encryption-based action stops the
services that would either interfere with it or record it. Database and backup
services hold files open and must be stopped before those files can be
encrypted; security and logging agents must be stopped so the activity is not
reported. The two motives frequently appear in the same command sequence.

## Observable
A process_creation event stopping, disabling or masking a security, logging,
backup or database service, or mass-killing such processes by name.

## Telemetry prerequisite
process_creation with full command line. The essential companion is agent
health monitoring: a security agent that stops reporting is the signal that
does not depend on seeing the command, and it catches the cases below where no
recognisable command is issued.

The sequence matters more than any single stop. Several different services
stopped within a short window by the same session is a far stronger indicator
than one stop, and is close to conclusive when it includes both a database and
a backup service. That correlation is a recommended follow-up and would merit
a higher severity than this rule carries on its own.

## Why it beats alerting on the alternative
Agent-health alerting alone is ambiguous - an agent can stop because of a
crash, a disk-full condition or a network partition. The stop command names the
actor and the intent, and arrives before the agent's heartbeat gap is even
detected.

## Known blind spots
1. Killing processes by PID rather than by name, which matches neither
      branch.
2. Stopping a service by signalling it directly from a compiled binary, with no
      systemctl or pkill invocation.
3. Services not in the enumerated list, which must be extended with the
      fleet's actual agent and database inventory at deployment time - the shipped
      list is generic.
4. Agents disabled by configuration change rather than by stopping the service,
      which leaves the process running but inert.
5. Container-internal service stops where the host sensor lacks attribution.
