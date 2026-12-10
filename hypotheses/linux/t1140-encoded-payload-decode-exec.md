# Hypothesis: T1140 - Linux Encoded Payload Decoded and Piped to Shell

- **Rule:** `proc_creation_lnx_encoded_payload_decode_exec`
- **Rule id:** `623e13e0-ecb7-abe3-9b04-5826441a74c4`
- **Technique:** T1140 - Deobfuscate/Decode Files or Information
- **Authored:** 2024-03-28 (Linux curated series, rule #29)

## Statement
An adversary with a single-command execution primitive cannot easily deliver a
multi-line script. Encoding it and decoding on the host solves that, and
simultaneously defeats content-based matching. The resulting command always
contains a decoder and a handoff to an interpreter in the same argv.

## Observable
A process_creation event whose command line contains both a decoding or
decompression step and a pipe or eval into an interpreter, without an
intervening write to a file.

## Telemetry prerequisite
process_creation with full, decoded command line. The same auditd caveat as
the reverse-shell rule applies and is the dominant failure mode: the payload
argument of `bash -c '...'` contains spaces and pipes, so auditd hex-encodes
it. If the pipeline does not decode `aN` fields and reassemble chunked
arguments, this rule matches nothing and reports no error. Verifying the
decoding is a promotion gate.

A valuable enrichment is to decode the base64 blob at alert time in the SIEM
and attach the plaintext to the alert; this turns a shape-based detection into
one where the analyst sees the actual payload. Where the backend supports it,
this should be built before promotion to stable.

## Why it beats alerting on the alternative
Matching on payload contents fails by construction - the point of the encoding
is that the contents are not visible. Matching on the decoder plus the
interpreter handoff targets the one part the adversary cannot remove without
abandoning the technique.

## Known blind spots
1. Decode to a file, chmod, then execute as a separate command. Deliberately
      excluded by the file-write filter and covered instead by the T1105 download
      rule and the setuid/chmod rules - keeping those paths out of this rule is
      what makes its FP rate tolerable.
2. Decoding performed inside an interpreter with no shell pipe at all
      (`python3 -c 'exec(__import__("base64").b64decode(s))'` with the blob
      inline). The python token list covers the common module names, but an
      obfuscated import chain will evade it.
3. Custom or layered encodings (XOR, ROT, custom alphabets) that use no
      standard decoder binary.
4. Compiled droppers that decode internally and never spawn an interpreter.
