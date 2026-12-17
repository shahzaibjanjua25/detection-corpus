# Hypothesis: T1018 - Linux Remote System Discovery Sweep

- **Rule:** `proc_creation_lnx_remote_system_discovery`
- **Rule id:** `77e7edfb-6e3b-adb1-7d48-be5879286d45`
- **Technique:** T1018 - Remote System Discovery
- **Authored:** 2024-04-04 (Linux curated series, rule #36)

## Statement
An adversary planning lateral movement needs targets. The cheapest sources are
the host's own records of its neighbours - the ARP table, /etc/hosts, and
above all known_hosts and the SSH client config, which list systems the
compromised identity can probably reach with credentials it already has.

## Observable
A process_creation event sweeping an address range, dumping the neighbour or
ARP table outside monitoring activity, or reading a host inventory or SSH
known-hosts file with a general-purpose read utility.

## Telemetry prerequisite
process_creation with full command line, complemented by read watches on the
inventory files:

    -w /etc/hosts -p r -k host_discovery

Per-user ~/.ssh/known_hosts cannot be watched fleet-wide as a static rule; the
same home-directory-root fallback as the private-key rule applies, with the
same limitation.

The single highest-value refinement is to treat the known_hosts read as a
distinct, higher-severity case rather than folding it in with /etc/hosts: a
read of known_hosts by a non-SSH process is far more specific than a read of
/etc/hosts, which half the system does. Splitting it into a variant rule is a
recommended follow-up and is recorded as a gap below rather than pretended
away here.

## Why it beats alerting on the alternative
Alerting on the resulting connections is too late and attributes the activity
to whatever credential was reused. The enumeration step is earlier, cheap to
observe, and names the process and user doing the looking.

## Known blind spots
1. Reading known_hosts or /etc/hosts from inside an interpreter or a compiled
      binary, which invokes none of the listed read utilities. The read watch
      above is the only cover.
2. Hashed known_hosts (HashKnownHosts yes) still gives the adversary a
      target list only if they can crack or correlate the hashes - the read is
      detected either way, but the intelligence value differs and triage should
      check.
3. Discovery from DNS, LDAP or a cloud metadata service rather than from local
      files.
4. A single ping to one host, deliberately excluded by the range requirement.
