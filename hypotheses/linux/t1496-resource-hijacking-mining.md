# Hypothesis: T1496 - Linux Cryptocurrency Mining Activity

- **Rule:** `proc_creation_lnx_resource_hijacking_mining`
- **Rule id:** `7dd01f82-19ab-705c-e8cf-84af5a23048a`
- **Technique:** T1496 - Resource Hijacking
- **Authored:** 2024-04-15 (Linux curated series, rule #47)

## Statement
An adversary monetising opportunistic access to Linux infrastructure will mine
cryptocurrency, because it requires no further access, no victim interaction
and no data handling. The miner must reach a pool, which means the pool address
and protocol appear in the command line or the configuration - and the process
must consume CPU continuously, which is visible independently of any
signature.

## Observable
A process_creation event executing a known miner, referencing the stratum
protocol or a known pool domain, or carrying miner-specific tuning flags.

## Telemetry prerequisite
process_creation with full command line. Two companions, both of which catch
what signatures cannot:

Resource telemetry. Sustained near-100% CPU by a single long-lived process is
the technique's defining characteristic and cannot be hidden without defeating
its purpose. A threshold analytic on sustained CPU by a non-allowlisted
process detects renamed and unknown miners, and should be the primary
detection where host metrics are collected.

Network telemetry. Stratum pool connections are distinctive in both destination
and traffic pattern, and DNS queries for pool domains are detectable even when
the binary is unknown. Pool domain blocklists are widely published and cheap to
apply.

This rule's signature approach is the fastest to deploy and the easiest to
evade; the resource analytic is the durable one.

## Why it beats alerting on the alternative
Waiting for a performance complaint is the common detection path today and is
slow and expensive. Catching the miner's launch names the process, the pool
and usually the wallet, which supports both immediate containment and
attribution across the estate - the same wallet often appears on every host the
same actor reached.

## Known blind spots
1. Renamed miner binaries with configuration in a file rather than argv, which
      defeat the Image and command-line branches entirely. This is common in
      current campaigns and is why the CPU analytic is a promotion gate rather
      than a suggestion.
2. Proxied mining through an internal relay, where the pool address never
      appears on the mining host.
3. Throttled miners configured to use a fraction of available CPU to avoid
      resource-based detection, which defeat a naive threshold analytic.
4. Mining inside a container where host process telemetry lacks attribution.
5. Browser-based or in-application mining that spawns no separate process.
