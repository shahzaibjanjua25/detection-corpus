# Lifecycle: proc_creation_lnx_network_service_scanning

- **Rule id:** `0605dafa-3fe7-cacf-018d-2b4c8a2d9b9c`
- **Technique:** T1046
- **Series position:** Linux curated rule #35

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-03 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Positive replay: `nmap -sS 10.0.0.0/24`, `nc -z 10.0.0.5 1-1024`, and
      `for p in $(seq 1 100); do (echo >/dev/tcp/10.0.0.5/$p) 2>/dev/null &&
      echo $p; done`. All three must alert.
2. Negative replay: a single `nc -z db 5432` wait-for-it check and a Kubernetes
      readiness probe cycle must not alert once the monitoring filter and the
      wait-for-it exclusion are in place.
3. Inventory authorised scanner hosts and engagement windows before deployment;
      the FP target is not achievable without that list.
4. Promoted to test as a review-queue feed. Promotion to stable requires the
      network-side scanning analytic to exist, since the compiled-tooling gap is
      otherwise uncovered.

## Promotion: test -> stable
1. **FP rate target:** < 10 events per 1,000 hosts per week into the review queue, excluding authorised scanner asset groups.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
