# Lifecycle: proc_creation_lnx_security_service_stop

- **Rule id:** `ebd174b8-3b90-1689-fa79-ba28c31c2034`
- **Technique:** T1489
- **Series position:** Linux curated rule #48

| Date       | Status       | Change                                   | Evidence |
|------------|--------------|------------------------------------------|----------|
| 2024-04-16 | experimental | Initial authoring with documented filters and gaps | Lab replay (see gates) |

## Promotion: experimental -> test
1. Extend the service list with the fleet's actual EDR, logging, backup and
      database inventory before deployment. The shipped list is a starting point
      and will not match a real estate exactly.
2. Positive replay: `systemctl stop auditd`, `systemctl mask rsyslog`, and
      `pkill -9 mysqld`. All three must alert.
3. Negative replay: a package upgrade that restarts a listed service must not
      alert.
4. Agent health monitoring must be in place before promotion to stable.
5. Build the multi-service-stop correlation rule, or record an exception,
      before promotion to stable.

## Promotion: test -> stable
1. **FP rate target:** < 5 alerts per 1,000 hosts per week outside declared maintenance windows.
2. 30 days in `test` with every alert triaged and no unexplained matches.
3. Suppressions exist only as SIEM-side asset-group or time-window scoping,
   never as edits that remove a detection branch.
4. Every companion control named in the hypothesis is deployed, or an explicit
   exception is recorded in this document with an owner.

## Demotion triggers
- FP rate exceeds 3x the target for two consecutive weeks.
- A telemetry or parser change breaks a field this rule depends on; the
  relevant promotion gate must then be re-run before the rule returns to test.
