# Hypothesis: T1219 - Linux Remote Access Software Installed or Executed

- **Rule:** `proc_creation_lnx_remote_access_software`
- **Rule id:** `f882afae-a98f-731c-7cdc-f1e67bbddf1f`
- **Technique:** T1219 - Remote Access Tools
- **Authored:** 2024-04-14 (Linux curated series, rule #46)

## Statement
An adversary who wants reliable, low-maintenance interactive access will
install commodity remote access software rather than build or maintain custom
C2. It survives reboots, handles NAT traversal, uses TLS to a reputable cloud
endpoint, and is frequently permitted by policy - and on a Linux server, where
no one has a desktop to support, its presence has no innocent explanation.

## Observable
A process_creation event executing a known remote access product, installing
one through a package manager or downloader, or starting a headless VNC server
with no password and a public bind.

## Telemetry prerequisite
process_creation with full command line. Two complementary sources:

Software inventory is the better detection for the installed case - a periodic
inventory diff showing a new remote access package is more reliable than
catching the install command, and it finds software installed before the
sensor was deployed. Where the estate has inventory tooling, this rule
complements it rather than replacing it.

Network telemetry for the vendors' cloud endpoints detects the tool even when
the binary is renamed, which is the main evasion against the Image list. The
vendor endpoints are well documented and stable, which makes this unusually
tractable compared with most C2 detection.

## Why it beats alerting on the alternative
Detecting the resulting interactive session is detecting ordinary-looking
encrypted traffic to a reputable destination. The install or first execution is
the point at which the tool is named, and on a server fleet it is also the
point at which a policy violation is unambiguous.

## Known blind spots
1. Renamed binaries, which defeat the Image list. Network telemetry to vendor
      endpoints is the cover and is a promotion gate.
2. Portable or self-contained builds run from a staging directory under an
      arbitrary name - the same gap, from a different direction.
3. Products not in the enumerated list; the list reflects what is currently
      common and will need periodic revision, which is recorded as a maintenance
      requirement below.
4. Browser-based remote access (a web-delivered session) that installs no
      binary at all.
5. Where the estate sanctions one of these products, that product is excluded
      and an adversary using the sanctioned product is invisible to this rule -
      an unavoidable consequence of the allowlist.
