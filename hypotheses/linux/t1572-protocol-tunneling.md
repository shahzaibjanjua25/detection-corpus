# Hypothesis: T1572 - Linux Protocol Tunneling and Reverse Proxy Establishment

- **Rule:** `proc_creation_lnx_protocol_tunneling`
- **Rule id:** `f44c75a2-6113-ca81-7e95-0eb259c47971`
- **Technique:** T1572 - Protocol Tunneling
- **Authored:** 2024-04-10 (Linux curated series, rule #42)

## Statement
An adversary inside a network that permits outbound connections but blocks
inbound ones will build a tunnel, turning their outbound channel into a route
back in. The tooling for this is small, well known, and usually has to be
downloaded onto the host first, which makes the execution event both
distinctive and preceded by a staging event.

## Observable
A process_creation event establishing SSH remote or dynamic forwarding,
launching a known tunnelling utility, or starting socat in listening mode.

## Telemetry prerequisite
process_creation with full command line. Two complementary signals that
materially improve this detection:

First, correlation with staging. Tunnelling utilities are rarely installed on
servers, so the execution is usually preceded within minutes by a download
(T1105) and a chmod +x. That three-step chain is far more specific than any one
step, and the correlation rule is a recommended follow-up.

Second, network telemetry. A long-lived outbound connection carrying
bidirectional traffic to an uncommon destination, or DNS traffic with unusually
large or frequent TXT queries for the DNS-tunnelling cases, detects the tunnel
even when the binary is renamed. The binary name is the weakest part of this
rule and the easiest thing for an adversary to change.

## Why it beats alerting on the alternative
Blocking or alerting on the outbound connection alone is impractical - the
whole point is that it uses a permitted protocol and port. The process launch
names the tool, the arguments name the remote endpoint and the forwarded
ports, which together give triage everything it needs.

## Known blind spots
1. A renamed tunnelling binary, which defeats the Image list entirely. This is
      the principal evasion and the reason the network-side analytic is named as a
      companion rather than an optional extra.
2. Tunnels implemented inside an interpreter or a compiled implant with no
      separate tunnelling process.
3. Tunnelling over HTTP/HTTPS through a legitimate service (a web shell
      proxying traffic, a cloud service used as a relay), which involves no
      tunnelling tool at all.
4. `ssh -L` without a bound listener on a non-loopback interface, which is the
      developer case the rule deliberately tolerates to stay usable.
