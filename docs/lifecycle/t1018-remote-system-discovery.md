# Lifecycle: proc_creation_lnx_remote_system_discovery

- **Rule id:** `77e7edfb-6e3b-adb1-7d48-be5879286d45`
- **Technique:** T1018
- **Series position:** Linux curated rule #36

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-04 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Positive replay: `fping -g 10.0.0.0/24`, `ip neigh show`,
      `cat ~/.ssh/known_hosts` and `grep -i host ~/.ssh/config`. All four must
      alert.
2. Negative replay: `ping -c1 gateway` (single target) and a monitoring-agent
      poll cycle must not alert.
3. Baseline container hosts separately before enabling the rule there; the
      resolv.conf and /etc/hosts reads at container start will otherwise dominate
      the queue.
4. Split the known_hosts read into its own higher-severity variant before
      promotion to stable, or record an explicit exception explaining why not.

## Promotion: test -> stable
1. **FP rate target:** < 20 events per 1,000 hosts per week into the review queue on server groups once monitoring and configuration-management parents are excluded.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
