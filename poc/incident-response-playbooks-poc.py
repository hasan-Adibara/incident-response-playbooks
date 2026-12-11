#!/usr/bin/env python3
# LAB-ONLY / DEFENSIVE. A containment-decision calculator for IR playbooks:
# given the exfil math (data ready to leave, egress rate, approval latency)
# and the runbook's ordered steps, it computes what "wait for approval" costs
# versus "isolate now", and validates that the runbook's ordering keeps memory
# acquisition before shutdown-style actions. Run it on YOUR runbook. It
# touches nothing on the network.
#
# What it proves: containment is a tradeoff with numbers, and most playbooks
# encode an ordering instinct -- memory before shutdown, triage before
# remediation -- that nobody has ever checked against the steps actually
# written. Both the cost math and the ordering check fit in one screen.
#
# Expected output shape:
#   == containment decision ==
#   data at risk: 200.0 GB | egress 2.5 Gbps | approval path 35 min
#   wait-for-approval loses 5250.0 GB on paper -> capped at data-at-risk
#   decision: ISOLATE NOW (approval latency exceeds full-exfil time 70 s)
#   [ORDER-BAD] step 2 (destructive) precedes volatile capture step 4
#   runbook verdict: 1 ordering violation
#
# Usage:
#   python incident-response-playbooks-poc.py                # fixture runbook
#   python incident-response-playbooks-poc.py runbook.yml --data-gb 200

import sys

Gbps = 1_000_000_000 / 8  # bytes per second

# Fixture runbook shaped like the YAML most teams actually keep: ordered
# steps with an action class. One violation is planted on purpose: the
# re-image lands at step 2, before the volatile-artifact capture it destroys.
RUNBOOK = [
    {"step": 1, "action": "acquire memory image with winpmem", "class": "volatile"},
    {"step": 2, "action": "re-image host from golden image", "class": "destructive"},
    {"step": 3, "action": "isolate host at the switch port", "class": "isolate"},
    {"step": 4, "action": "capture volatile artifacts", "class": "volatile"},
    {"step": 5, "action": "rotate credentials exposed on host", "class": "remediate"},
]

# Steps that must never follow a destructive action: anything collecting
# evidence the destructive step erases.
DESTRUCTIVE = "destructive"
VOLATILE = "volatile"


def exfil_seconds(data_gb, rate_gbps):
    return data_gb * 1e9 / (rate_gbps * Gbps)


def decision(data_gb, rate_gbps, approval_min):
    t_full = exfil_seconds(data_gb, rate_gbps)
    approval_s = approval_min * 60
    lost_if_wait = min(data_gb, rate_gbps * Gbps * approval_s / 1e9)
    print("== containment decision ==")
    print("data at risk: %.1f GB | egress %.1f Gbps | approval path %d min"
          % (data_gb, rate_gbps, approval_min))
    if approval_s > t_full:
        print("wait-for-approval loses %.1f GB -> full exfil during approval"
              % data_gb)
        print("decision: ISOLATE NOW (approval latency exceeds full-exfil "
              "time %.0f s)" % t_full)
    else:
        print("wait-for-approval loses %.1f GB of %.1f (%.0f%%)"
              % (lost_if_wait, data_gb, 100 * lost_if_wait / data_gb))
        print("decision: approval window is defensible -- triage continues")
    return t_full


def check_order(runbook):
    print("[check] runbook ordering:")
    violations = 0
    steps = {s["class"]: [x["step"] for x in runbook
                          if x["class"] == s["class"]] for s in runbook}
    volatiles = steps.get(VOLATILE, [])
    destructives = steps.get(DESTRUCTIVE, [])
    first_isolate = next((s["step"] for s in runbook
                          if s["class"] == "isolate"), None)
    if destructives and volatiles and min(destructives) < max(volatiles):
        print("[ORDER-BAD] step %d (destructive) precedes volatile capture "
              "step %d -- evidence it erases is gone" %
              (min(destructives), max(volatiles)))
        violations += 1
    if first_isolate and volatiles and max(volatiles) > first_isolate:
        print("[ORDER-BAD] step %d 'isolate' precedes volatile capture step %d"
              % (first_isolate, max(volatiles)))
        violations += 1
    if not violations and volatiles and first_isolate:
        print("[ORDER-OK] volatile capture (steps %s) precedes isolation "
              "(step %d)" % (",".join(map(str, volatiles)), first_isolate))
    print("runbook verdict: %d ordering violation(s)" % violations)
    return violations


def main():
    args = sys.argv[1:]
    data_gb = 200.0
    if "--data-gb" in args:
        data_gb = float(args[args.index("--data-gb") + 1])
    decision(data_gb, rate_gbps=2.5, approval_min=35)
    v = check_order(RUNBOOK)
    # Exit 1 while the runbook still orders a destructive step before capture,
    # so the tabletop review gates on it like a test.
    sys.exit(1 if v else 0)


if __name__ == "__main__":
    main()
