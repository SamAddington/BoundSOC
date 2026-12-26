"""Run with python3 -m boundsoc from the repository root."""

import argparse
import difflib
import json
import sys

from .losses import single_losses, verify_subsets
from .replay import read, replay, summarize


def pretty(value):
    return json.dumps(value, sort_keys=True, indent=2)


def display(report):
    print("C17 / P3   |   synthetic replay   |   no actions executed")
    for name, result in report["scenarios"].items():
        print(f"\nFigure {result['figure']}  {name}  |  A(R) = {', '.join(result['automatic'])}")
        print("ID  Proposal                   Initial route    Later review      Verification")
        for d, history in result["history"].items():
            first = history[0]
            last = history[-1]
            follow = f"{last['time']} {last['route']}" if len(history) > 1 else "-"
            task = result["tasks"][d]
            state = task["state"]
            if state == "pending":
                state += f" {task['pending_minutes']} min"
            if state == "unverified":
                elapsed = next(iter(task["effects"].values()))["unverified_minutes"]
                state += f" {elapsed} min"
            if state == "verified":
                state += f" +{task['gap_minutes']} min"
            print(f"{d}  {first['operation']:26} {first['route']:16} {follow:17} {state}")
        print("D3 failed checks:", ", ".join(result["history"]["D3"][0]["failed"]))
        effects = result["tasks"]["D5"].get("effects", {})
        revoked = effects.get("sessions_revoked", {}).get("gap_minutes")
        if revoked is not None:
            print(f"D5 revocation gap {revoked} min. Reset requirement confirmation:",
                  "verified" if "gap_minutes" in effects.get("reset_required", {}) else "absent")
        task = result["tasks"]["D6"]
        if task["state"] == "verified":
            f = result["forwarding"]
            end = task["effects"]["rule_removed"]["verified_at"]
            deadline = "met" if f["deadline_met"] else f"missed by {f['late_minutes']} min"
            print(f"D6 {task['authorized_at']} -> {end}  |  gap {task['gap_minutes']} min"
                  f"  |  exposure {f['exposure_minutes']} min  |  deadline {deadline}")
        if result["unmatched_records"]:
            print("WARNING: unmatched service records:", len(result["unmatched_records"]))
    print("\nSingle losses relative to full staffing (09:10)")
    for resource, trial in report["single_losses"].items():
        print(f"{resource:20} A(R') = {', '.join(trial['automatic']) or 'empty':12}"
              f"  changed cards: {', '.join(trial['changes']) or '-'}")
    if "verification" in report:
        v = report["verification"]
        print(f"\nPASS: expected results matched. {v['configurations']:,} configurations,"
              f" {v['deletions']:,} one-resource deletions, 0 expansions.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true",
                        help="check expected results and every resource deletion")
    parser.add_argument("--json", action="store_true", help="emit full machine-readable replay")
    args = parser.parse_args()
    case = read("c17.json")
    scenarios = {k: replay(case, v) for k, v in read("scenarios.json").items()}
    report = {"scenarios": scenarios, "single_losses": single_losses(case)}
    if args.verify:
        expected = read("expected.json")
        actual = {k: summarize(v) for k, v in scenarios.items()}
        if actual != expected:
            diff = difflib.unified_diff(pretty(expected).splitlines(), pretty(actual).splitlines(),
                                        "data/expected.json", "replay", lineterm="")
            raise ValueError("\n".join(diff))
        for scenario in scenarios.values():
            if scenario["unmatched_records"] or not scenario["rule_recheck_passed"]:
                raise ValueError("Unexpected record or failed rule recheck")
        report["verification"] = verify_subsets(case)
    if args.json:
        print(pretty(report))
    else:
        display(report)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError) as error:
        sys.exit(f"Replay failed: {error}")
