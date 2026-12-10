# Lifecycle: proc_creation_lnx_encoded_payload_decode_exec

- **Rule id:** `623e13e0-ecb7-abe3-9b04-5826441a74c4`
- **Technique:** T1140
- **Series position:** Linux curated rule #29

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-03-28 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Positive replay: `echo <b64> | base64 -d | bash`,
      `base64 -d /tmp/p | sh`, and
      `python3 -c "import base64;exec(base64.b64decode('...'))"`. All three must
      alert.
2. Negative replay: `base64 -d blob > /tmp/out`, `tar -xzf archive.tgz` and a
      routine `zcat log.gz | grep error` must not alert - this gate validates the
      file-write filter.
3. auditd argv decoding and chunk reassembly must be verified on an
      auditd-only host, as for the reverse-shell rule. A pass on EDR telemetry
      alone does not satisfy this gate.
4. SIEM-side base64 decoding enrichment implemented, or an accepted exception
      recorded, before promotion to stable.

## Promotion: test -> stable
1. **FP rate target:** < 3 alerts per 1,000 hosts per week once CI runner and configuration-management asset groups are scoped out.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
