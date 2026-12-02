#!/usr/bin/env python3
"""
Zero-Trust Policy Simulator - request evaluator.

Evaluation pipeline (every stage must pass; first failure ends evaluation):
  1. VALIDATION : is the request well-formed?            (fail closed)
  2. AUTHN      : known, enabled, authenticated user? MFA when the resource requires it?
  3. RBAC       : is the user's role granted this resource, at sufficient privilege level?
  4. ACL        : ordered rules, top-down, FIRST MATCH WINS; no match -> implicit deny.

Authentication answers "who are you?". Authorization (RBAC + ACL) answers
"what may you do?". Passing stage 2 grants nothing by itself.

Usage (single request):
  python evaluator.py --user admin_01 --src-ip 10.1.5.20 \
         --resource Prod_Server --proto tcp --port 22
  python evaluator.py --lint --policy data/policies_shadowed.json
Policy/user/resource files may be .json or .yaml/.yml (YAML needs: pip install pyyaml).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
ALL_PORTS = frozenset(range(1, 65536))


def load_data(path):
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError:
            sys.exit("YAML file given but PyYAML is missing: pip install pyyaml")
        return yaml.safe_load(text)
    return json.loads(text)


@dataclass
class Decision:
    permit: bool
    stage: str      # VALIDATION | AUTHN | RBAC | ACL
    rule_id: str    # exact rule / check that produced the decision
    reason: str

    @property
    def action(self):
        return "PERMIT" if self.permit else "DENY"


# ---------- matching helpers -------------------------------------------------
def _is_any(v):
    return v is None or str(v).lower() in ("any", "*")


def ports_to_set(spec):
    """Accepts 'any', 22, [22, 443] or '8000-8100'."""
    if _is_any(spec):
        return ALL_PORTS
    if isinstance(spec, int):
        return frozenset([spec])
    if isinstance(spec, (list, tuple)):
        return frozenset(int(p) for p in spec)
    if isinstance(spec, str) and "-" in spec:
        lo, hi = spec.split("-")
        return frozenset(range(int(lo), int(hi) + 1))
    return frozenset([int(spec)])


def _net(spec):
    return ipaddress.ip_network(spec, strict=False)


def covers(a, b):
    """True if rule `a` matches every packet rule `b` could match (a shadows b)."""
    if not _is_any(a["src"]):
        if _is_any(b["src"]):
            return False
        na, nb = _net(a["src"]), _net(b["src"])
        if na.version != nb.version or not nb.subnet_of(na):
            return False
    if not _is_any(a["dst"]) and (_is_any(b["dst"]) or a["dst"] != b["dst"]):
        return False
    if not _is_any(a["proto"]) and (_is_any(b["proto"]) or a["proto"].lower() != b["proto"].lower()):
        return False
    return ports_to_set(b.get("port", "any")) <= ports_to_set(a.get("port", "any"))


def partially_shadows(a, b):
    """True if `a` covers b's destination/proto/ports and the source ranges overlap
    (so `b` is unreachable for the overlapping sources, though not for all)."""
    if _is_any(a["src"]) or _is_any(b["src"]):
        src_overlap = True
    else:
        na, nb = _net(a["src"]), _net(b["src"])
        src_overlap = na.version == nb.version and na.overlaps(nb)
    return src_overlap and covers({**a, "src": "any"}, {**b, "src": "any"})


# ---------- evaluator ---------------------------------------------------------
class PolicyEvaluator:
    def __init__(self, users, resources, policy):
        self.users = {u["id"]: u for u in users["users"]}
        self.resources = {r["name"]: r for r in resources["resources"]}
        self.policy = policy
        self.roles = policy["roles"]
        self.rules = policy["acl_rules"]

    @classmethod
    def from_files(cls, policy_path=None):
        return cls(load_data(DATA / "users.json"),
                   load_data(DATA / "resources.json"),
                   load_data(policy_path or DATA / "policies.json"))

    # -- stages --
    def evaluate(self, req):
        try:
            src = ipaddress.ip_address(req["source_ip"])
            port = int(req["port"])
            proto = str(req["proto"]).lower()
            if not 1 <= port <= 65535 or proto not in ("tcp", "udp", "icmp"):
                raise ValueError
        except (KeyError, ValueError, TypeError):
            return Decision(False, "VALIDATION", "REQUEST-INVALID",
                            "Malformed request (bad IP, protocol or port): fail closed")

        # Stage 2: authentication
        user = self.users.get(req.get("user"))
        if user is None:
            return Decision(False, "AUTHN", "AUTHN-UNKNOWN-USER", "Identity not found in the identity store")
        if not user.get("authenticated"):
            return Decision(False, "AUTHN", "AUTHN-FAILED",
                            "User is not authenticated; policies are not even consulted")
        if not user.get("enabled", True):
            return Decision(False, "AUTHN", "AUTHN-DISABLED", "Account is disabled despite valid credentials")

        resource = self.resources.get(req.get("resource"))
        if resource is None:
            return Decision(False, "VALIDATION", "RESOURCE-UNKNOWN", "Unknown resource; nothing to authorize")
        if resource.get("require_mfa") and not user.get("mfa_verified"):
            return Decision(False, "AUTHN", "AUTHN-MFA-REQUIRED",
                            f"{resource['name']} requires MFA and the session has none")

        # Stage 3: RBAC (authorization by identity/role)
        role = self.roles.get(user["role"])
        if role is None:
            return Decision(False, "RBAC", "RBAC-UNKNOWN-ROLE", f"Role '{user['role']}' is not defined")
        allowed = role["allowed_resources"]
        if "*" not in allowed and resource["name"] not in allowed:
            return Decision(False, "RBAC", "RBAC-ROLE-MISMATCH",
                            f"Role {user['role']} was never granted {resource['name']} (least privilege)")
        if role["privilege_level"] < resource["min_privilege"]:
            return Decision(False, "RBAC", "RBAC-PRIVILEGE-LOW",
                            f"Privilege {role['privilege_level']} < required {resource['min_privilege']}")

        # Stage 4: ordered ACL, first match wins
        for rule in self.rules:
            if self._acl_match(rule, src, resource["name"], proto, port):
                permit = rule["action"].lower() == "permit"
                return Decision(permit, "ACL", rule["id"], rule.get("description", "ACL rule matched"))
        default_permit = str(self.policy.get("default_action", "deny")).lower() == "permit"
        return Decision(default_permit, "ACL", "ACL-IMPLICIT-DENY",
                        "No ACL rule matched; default policy is deny (fail-safe default)")

    @staticmethod
    def _acl_match(rule, src, dst, proto, port):
        if not _is_any(rule["src"]) and src not in _net(rule["src"]):
            return False
        if not _is_any(rule["dst"]) and rule["dst"] != dst:
            return False
        if not _is_any(rule["proto"]) and rule["proto"].lower() != proto:
            return False
        return port in ports_to_set(rule.get("port", "any"))

    # -- static policy analysis --
    def lint(self):
        findings = []
        if str(self.policy.get("default_action", "deny")).lower() != "deny":
            findings.append(("HIGH", "default_action", "Default action is not deny (violates fail-safe defaults)"))
        for name, role in self.roles.items():
            if "*" in role["allowed_resources"]:
                findings.append(("HIGH", f"role:{name}", "Wildcard '*' resource grant violates least privilege"))
        for i, early in enumerate(self.rules):
            if early["action"].lower() == "permit" and _is_any(early["src"]) and \
                    (_is_any(early["dst"]) or _is_any(early["port"])):
                findings.append(("HIGH", early["id"], "PERMIT from ANY source with wildcard destination/port"))
            elif early["action"].lower() == "permit" and _is_any(early["port"]):
                findings.append(("MEDIUM", early["id"], "PERMIT on ANY port (should list specific ports)"))
            for late in self.rules[i + 1:]:
                if covers(early, late):
                    if early["action"].lower() != late["action"].lower():
                        findings.append(("HIGH", late["id"],
                            f"UNREACHABLE: {early['action'].upper()} rule {early['id']} above it shadows it "
                            f"and has the opposite action"))
                    else:
                        findings.append(("LOW", late["id"],
                            f"Redundant: fully covered by earlier rule {early['id']}"))
                elif early["action"].lower() != late["action"].lower() and partially_shadows(early, late):
                    findings.append(("HIGH", late["id"],
                        f"PARTIALLY SHADOWED: {early['action'].upper()} rule {early['id']} above it "
                        f"overrides it for overlapping source addresses"))
        return findings


def write_audit(path, req, decision, extra=None):
    entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "request": req,
             "decision": decision.action, "stage": decision.stage,
             "rule_id": decision.rule_id, "reason": decision.reason}
    if extra:
        entry.update(extra)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def main():
    ap = argparse.ArgumentParser(description="Evaluate one simulated connection request")
    ap.add_argument("--policy", default=str(DATA / "policies.json"))
    ap.add_argument("--user"); ap.add_argument("--src-ip"); ap.add_argument("--resource")
    ap.add_argument("--proto", default="tcp"); ap.add_argument("--port", type=int)
    ap.add_argument("--lint", action="store_true", help="statically analyse the policy file")
    ap.add_argument("--log", default=str(BASE / "logs" / "audit.log"))
    a = ap.parse_args()

    ev = PolicyEvaluator.from_files(a.policy)
    if a.lint:
        print(f"Lint report for {a.policy}")
        for sev, where, msg in ev.lint() or [("OK", "-", "no findings")]:
            print(f"  [{sev:6}] {where}: {msg}")
        return
    if not (a.user and a.src_ip and a.resource and a.port):
        ap.error("--user, --src-ip, --resource and --port are required (or use --lint)")
    req = {"user": a.user, "source_ip": a.src_ip, "resource": a.resource, "proto": a.proto, "port": a.port}
    d = ev.evaluate(req)
    write_audit(a.log, req, d)
    print(f"{d.action}  stage={d.stage}  rule={d.rule_id}\n  {d.reason}")
    sys.exit(0 if d.permit else 1)


if __name__ == "__main__":
    main()
