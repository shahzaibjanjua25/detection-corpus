# Lifecycle: proc_creation_lnx_remote_access_software

- **Rule id:** `f882afae-a98f-731c-7cdc-f1e67bbddf1f`
- **Technique:** T1219
- **Series position:** Linux curated rule #46

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-14 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Sanctioned-software inventory gate, first: obtain IT's list of approved
      remote access products and record it here. The rule cannot be deployed
      coherently without it.
2. Positive replay, lab only: install and start one non-sanctioned product
      from the list, and start `x11vnc -nopw -forever`. Both must alert.
3. Negative replay: the sanctioned product's normal operation on a managed host
      must not alert.
4. Network detection for vendor endpoints must be in place before promotion to
      stable.
5. Maintenance: review the product list every six months. Record the review
      date here; an unreviewed list is the predictable failure mode for this rule
      and the reason it degrades silently rather than noisily.

## Promotion: test -> stable
1. **FP rate target:** < 1 alert per 1,000 server hosts per week; workstation groups are scoped separately and are expected to carry sanctioned products.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
