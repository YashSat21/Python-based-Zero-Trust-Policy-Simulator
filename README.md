# Python-based-Zero-Trust-Policy-Simulator

A Python simulator that evaluates synthetic network connection requests against
**authentication checks, Role-Based Access Control (RBAC) and an ordered Network ACL**,
ending in an **implicit deny**. Pure standard library; no hardware, no installs.

## Quick start
```bash
python3 run_scenarios.py                       # full evidence run (17 scenarios + policy lint)
python3 evaluator.py --user admin_01 --src-ip 10.1.5.20 --resource Prod_Server --proto tcp --port 22
python3 evaluator.py --lint --policy data/policies_shadowed.json
```
Optional: policy/user/resource files may also be YAML (`pip install pyyaml`).
Every decision is appended to `logs/audit.log` (JSON lines) with the exact rule ID.
A saved run is in `logs/demo_output.txt`.

## Architecture
| Component | File | Role |
|---|---|---|
| Identity & Role Store | `data/users.json` | Users, roles, `authenticated`, `mfa_verified`, `enabled` |
| Resource Inventory | `data/resources.json` | Assets, IPs, zones, `min_privilege`, `require_mfa` |
| Policy Engine | `data/policies*.json` | Role grants (RBAC) + ordered ACL rules + default action |
| Request Evaluator | `evaluator.py` | Runs the pipeline, returns decision + rule ID, lints policies |
| Evidence suite | `scenarios.json`, `run_scenarios.py` | Requests with expected outcomes (PASS/FAIL) |

### Evaluation pipeline (first failure ends evaluation)
1. **Validation** - malformed IP/port/protocol, unknown resource: deny (fail closed)
2. **Authentication** - known user? enabled? authenticated? MFA if the resource requires it?
3. **RBAC** - role must be granted the resource *and* meet its minimum privilege level
4. **ACL** - rules checked top-down on source CIDR, destination, protocol, port; **first match wins**; no match = **implicit deny**

## Evidence: scenario map
| ID | Scenario | Result | Concept |
|---|---|---|---|
| S01 | `guest_01` (unauthenticated) -> HR_Database | DENY `AUTHN-FAILED` | Authentication precedes authorization |
| S02 | `intern_01` -> Prod_Server SSH | DENY `RBAC-ROLE-MISMATCH` | Least privilege |
| S03 | `admin_01` @10.1.5.20 -> Prod_Server SSH | PERMIT `ACL-001` | Granular authorization |
| S04 | `admin_02` (no MFA) -> Prod_Server | DENY `AUTHN-MFA-REQUIRED` | Zero-trust authentication strength |
| S05 | `admin_01` -> HR_Database | DENY `RBAC-ROLE-MISMATCH` | Privilege level alone is not authorization |
| S06 | `hr_01` @10.1.8.15 -> HR_Database 5432 | PERMIT `ACL-004` | Second valid flow |
| S07 | `dev_01` -> Dev_Server UDP/9999 | DENY `ACL-IMPLICIT-DENY` | Default policy behaviour |
| S08 | Admin from 203.0.113.9 | DENY `ACL-006` | Source-IP condition |
| S09 / S10 | 10.1.5.255 vs 10.1.6.1 | PERMIT / DENY | CIDR boundary |
| S11 | Port 23 instead of 22 | DENY `ACL-006` | Port boundary |
| S12-S14 | Unknown user, disabled account, port 70000 | DENY | Fail-closed handling |
| S15 | **Misconfig:** broad DENY above specific PERMIT | DENY `SHADOW-001` | Rule order / shadowing |
| S16 | **Misconfig:** wildcard role for intern | PERMIT `ACL-001` | Violated least privilege |
| S17 | **Misconfig:** broad PERMIT above telnet DENY | PERMIT `ACL-001` | Exposed insecure port |

Note the contrast pairs: **S03 vs S15** (same request, legitimate access lost), **S02 vs S16** and
**S11 vs S17** (same request, unauthorized access gained). Only the policy changed.

## Risk analysis: consequences of incorrectly configured policies
**1. Overly permissive rules (`PERMIT ANY ANY`, `*` wildcards, "any port").**
They violate least privilege. If one low-level account (like the intern in S16) is phished, the
attacker inherits every wildcard grant and can move laterally to production and sensitive data. Blast radius
grows from one account to the whole network, and audit logs show "permitted" activity, so the abuse
looks legitimate.

**2. Shadowed / misordered rules.** ACLs are first-match-wins, so order is logic.
* *Broad DENY above a specific PERMIT* (S15): the legitimate admin is blocked, a self-inflicted denial of
  service that often leads to emergency "temporary" permit-any rules, which is risk #1.
* *Broad PERMIT above a specific DENY* (S17): the protective deny never fires, silently exposing
  cleartext telnet on production. This failure is dangerous because nothing visibly breaks.

Mitigations shown in this project: explicit rule IDs in every log line, a default-deny fallback, defense in depth
(RBAC and ACL must both agree), and the static **linter** (`--lint`) that flags wildcards, unreachable
rules and partial shadowing before a policy is deployed.

## Verification prompt
**Does successful authentication automatically establish authorization to access all network resources?**

**No.** Authentication proves *who* the user is; authorization decides *what* that identity may do, via
RBAC roles and ACLs. Under least privilege an authenticated user starts with zero access and receives only what
their role requires. The simulator shows this directly: `intern_01` and `admin_01` both authenticate
successfully (S02, S05) yet are denied; `admin_02` authenticates but is denied for lacking MFA (S04);
and even a fully authorized user is denied on an unlisted port (S07).

## Extending it
Add users/resources/rules in `data/`, add a scenario to `scenarios.json` with its expected decision and
rule ID, and re-run `run_scenarios.py` (exit code is non-zero if any scenario deviates, so it also works as a regression test).
Ideas: time-of-day conditions, rule hit counters, device-posture attributes, a "what-if" diff between two policy files.