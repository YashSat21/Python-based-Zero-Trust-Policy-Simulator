#!/usr/bin/env python3
"""Runs the evidence test suite (scenarios.json) and prints a log/screenshot-friendly report."""
import json
import sys
from pathlib import Path

from evaluator import BASE, DATA, PolicyEvaluator, write_audit

AUDIT = BASE / "logs" / "audit.log"


def main():
    scenarios = json.loads((BASE / "scenarios.json").read_text())
    AUDIT.parent.mkdir(exist_ok=True)
    AUDIT.write_text("")                       # fresh log for each demo run
    cache, rows, failures = {}, [], 0

    print("=" * 78)
    print(" ZERO-TRUST POLICY SIMULATOR - EVIDENCE RUN")
    print("=" * 78)
    for s in scenarios:
        ev = cache.setdefault(s["policy"], PolicyEvaluator.from_files(DATA / s["policy"]))
        r = s["request"]
        d = ev.evaluate(r)
        ok = d.action == s["expect"]["decision"] and d.rule_id == s["expect"]["rule_id"]
        failures += not ok
        write_audit(AUDIT, r, d, {"scenario": s["id"], "policy": s["policy"], "test": "PASS" if ok else "FAIL"})
        rows.append((s["id"], s["name"], d.action, d.rule_id, ok))

        print(f"\n[{s['id']}] {s['name']}")
        print(f"  Concept : {s['concept']}")
        print(f"  Policy  : {s['policy']}")
        print(f"  Request : {r['user']} @ {r['source_ip']} -> {r['resource']} {r['proto']}/{r['port']}")
        print(f"  Decision: {d.action:6} stage={d.stage} rule={d.rule_id}")
        print(f"  Reason  : {d.reason}")
        if "impact" in s:
            print(f"  IMPACT  : {s['impact']}")
        print(f"  Expected: {s['expect']['decision']} via {s['expect']['rule_id']} -> {'PASS' if ok else 'FAIL'}")

    print("\n" + "=" * 78)
    print(" SUMMARY")
    print("=" * 78)
    print(f" {'ID':4} {'Scenario':52} {'Result':7} {'Rule':20} Test")
    for sid, name, act, rule, ok in rows:
        print(f" {sid:4} {name[:51]:52} {act:7} {rule:20} {'PASS' if ok else 'FAIL'}")
    print(f"\n {len(rows) - failures}/{len(rows)} scenarios behaved as expected")

    print("\n" + "=" * 78)
    print(" STATIC POLICY LINT (detects the misconfigurations demonstrated above)")
    print("=" * 78)
    for pol in sorted({s["policy"] for s in scenarios}):
        print(f"\n {pol}")
        for sev, where, msg in cache[pol].lint() or [("OK", "-", "no findings")]:
            print(f"   [{sev:6}] {where}: {msg}")
    print(f"\n Audit log written to {AUDIT.relative_to(BASE)}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
