# Lifecycle: proc_creation_lnx_protocol_tunneling

- **Rule id:** `f44c75a2-6113-ca81-7e95-0eb259c47971`
- **Technique:** T1572
- **Series position:** Linux curated rule #42

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-10 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Positive replay: `ssh -R 8080:localhost:80 user@remote`,
      `chisel client remote:8080 R:socks`, and
      `socat tcp-listen:9000,fork tcp:10.0.0.5:22`. All three must alert.
2. Negative replay: a sanctioned cloudflared service start and an ordinary
      `ssh -L 5432:db:5432 bastion` from an engineering host must behave as
      configured - the first excluded, the second routed to review.
3. Inventory sanctioned tunnelling services with their business owners before
      deployment. This list is the rule's precision mechanism and promotion to
      stable requires it to be reviewed and dated.
4. A network-side long-lived-connection or DNS-volume analytic must exist
      before promotion to stable, since the renamed-binary gap is otherwise
      uncovered.

## Promotion: test -> stable
1. **FP rate target:** < 3 alerts per 1,000 hosts per week once sanctioned tunnelling services and engineering asset groups are scoped.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
