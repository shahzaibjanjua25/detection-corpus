# Hypothesis: T1046 - Linux Network Service Discovery Scanning

- **Rule:** `proc_creation_lnx_network_service_scanning`
- **Rule id:** `0605dafa-3fe7-cacf-018d-2b4c8a2d9b9c`
- **Technique:** T1046 - Network Service Discovery
- **Authored:** 2024-04-03 (Linux curated series, rule #35)

## Statement
An adversary with a foothold does not know the network. Before moving
laterally they enumerate what is reachable, and on Linux they either use an
installed scanner or build a sweep from netcat or bash. Either way the activity
originates from a host that has no business scanning.

## Observable
A process_creation event launching a known scanner, a netcat zero-I/O sweep,
or a shell loop that opens /dev/tcp sockets across a range.

## Telemetry prerequisite
process_creation with full command line. The complementary and in some ways
superior source is network telemetry: a single source address initiating
connections to many destination ports or many destination addresses in a short
window, which catches scanners this rule does not know about and compiled
tooling that never appears in argv.

Both have a role. The network view detects the behaviour regardless of tooling;
the process view names the process, the user and the parent, which is what
triage needs. Where the estate has flow telemetry, the network analytic should
be the primary and this rule the enrichment.

## Why it beats alerting on the alternative
Alerting on the connections alone gives no actor. Alerting on scanner
installation misses pre-installed tools and improvised sweeps. The process
launch is the point where tool, actor and intent are all visible together.

## Known blind spots
1. Compiled or statically linked scanners under an arbitrary filename, which
      match no Image in the list. The network analytic is the answer, and this
      gap is why the rule is medium rather than high.
2. Slow or low-volume scanning spread over hours, which neither this rule's
      loop heuristic nor a naive network threshold will catch.
3. Scanning performed from a compromised container with its own network
      namespace, where host process telemetry may not attribute it.
4. Single-target port checks, deliberately excluded: the loop and -z
      requirements exist to keep health checks out, and an adversary probing one
      port at a time is accepted as out of scope here.
