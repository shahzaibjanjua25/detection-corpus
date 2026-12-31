# Hypothesis: T1486 - Linux Mass File Encryption Indicators

- **Rule:** `proc_creation_lnx_mass_file_encryption`
- **Rule id:** `058d827b-2ac3-2194-eabf-4c1afc0ca138`
- **Technique:** T1486 - Data Encrypted for Impact
- **Authored:** 2024-04-18 (Linux curated series, rule #50)

## Statement
An adversary at the impact stage encrypts data to deny access to it. On Linux,
where ransomware is less mature than on Windows, a meaningful share of
incidents use improvised encryption - a shell loop over openssl or gpg - rather
than a purpose-built binary, and those improvised cases are visible on the
command line.

## Observable
A process_creation event running an encryption utility recursively against a
data directory, a find pipeline feeding an encryption command, a known
ransomware binary name, or a ransom-note filename.

## Telemetry prerequisite
process_creation with full command line. The limitation must be stated
plainly: a compiled ransomware binary opens, encrypts and rewrites files
in-process. It issues no per-file command and spawns no encryption utility, so
this rule sees nothing at all beyond its binary-name list, which any family
trivially defeats by renaming.

The detection that actually covers the technique is file-behaviour based: a
single process modifying a large number of files across many directories in a
short window, with the write pattern of whole-file rewrites and, often, an
extension change. That analytic is independent of tooling, independent of
naming, and is the only thing that catches a novel family. Where the estate has
file-event telemetry at sufficient volume, it should be built as the primary
detection, with this rule as the fast-deploy complement for improvised cases.

A second, cheap and surprisingly effective signal is a canary file: a watched
file in each data directory that nothing legitimate should ever modify. Its
modification is close to a zero-false-positive indicator of mass encryption.

## Why it beats alerting on the alternative
There is no earlier observable at the impact stage - by definition the
adversary has already achieved everything else. The value of detecting here is
measured in how many files are saved between the first encryption and
containment, which is why detection speed matters more than precision and why
the volume-based analytic, which fires within seconds, outranks the
signature.

## Known blind spots
1. Compiled, renamed ransomware encrypting in-process. This is the majority case
      and this rule does not cover it. The file-behaviour analytic is the answer
      and is a promotion gate, not an optional extra.
2. Encryption performed inside an interpreter with no external utility
      (Python's cryptography library over a directory walk).
3. Targeted encryption of a small number of high-value files, which no
      volume-based analytic will catch.
4. Encryption of network-mounted or object storage from a host, where the
      host's own file telemetry does not see the writes.
5. Hypervisor-level encryption of virtual machine images, as in the ESXi
      campaigns, which is outside a guest-level rule's scope entirely.
