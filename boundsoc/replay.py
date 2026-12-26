"""Replay approvals and compare authorized tasks with synthetic service records."""

import json
from pathlib import Path

from .policy import RESOURCES, autonomous, decide, initial, minute, visible

DATA = Path(__file__).resolve().parent.parent / "data"
# An approval alone is insufficient. Each effect has its own evidence source.
EFFECTS = {
    "open_ticket": {"ticket_opened": "ticket_history"},
    "block_address": {"address_blocked": "gateway_history"},
    "disable_account": {"account_disabled": "identity_history"},
    "revoke_and_require_reset": {
        "sessions_revoked": "identity_history", "reset_required": "identity_history"
    },
    "remove_rule": {"rule_removed": "mail_history"},
    "isolate_server": {"server_isolated": "endpoint_history"},
}


def read(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def check_rule(case, card, recheck):
    """Model the recheck at execution. Never reuse an earlier grant."""
    rule = case["events"]["E5"]
    actor = "mail_adapter" if card["route"] == "automatic" else "duty_analyst"
    return bool(
        card["status"] == "ALLOW" and recheck and recheck["actor"] == actor
        and recheck["policy"] == case["context"]["current_policy"] == card["policy"]
        and recheck["target"] == card["target"] == f"{rule['account']}/{rule['rule']}"
        and recheck["destination"] == rule["destination"] == case["context"]["blocked_destination"]
        and recheck["config_preserved"]
        and minute(card["time"]) <= minute(recheck["time"]) <= minute(case["cutoff"])
    )


def measure(history, records, cutoff):
    """Equation (4). Keep the first permission across reviews, retries and handoffs."""
    end = minute(cutoff)
    entered = minute(history[0]["time"])
    if end < entered:
        raise ValueError("Cutoff precedes submission")
    eligible = [c for c in history if c["status"] == "ALLOW" and minute(c["time"]) <= end]
    if not eligible:
        if history[0]["status"] == "BLOCK":
            return {"state": "blocked"}
        return {"state": "pending", "pending_minutes": end - entered}

    card = min(eligible, key=lambda c: minute(c["time"]))
    start = minute(card["time"])
    effects = {}
    for effect, source in EFFECTS[card["operation"]].items():
        matches = []
        for record in records:
            if (record["decision"] != card["id"] or record["target"] != card["target"]
                    or record["effect"] != effect or record["source"] != source):
                continue
            actual = minute(record["time"])
            verified = minute(record["observed_at"])
            if verified < actual:
                raise ValueError("Confirmation precedes effect")
            if start <= actual <= verified <= end:
                matches.append(record)
        if matches:
            first = min(matches, key=lambda r: (r["observed_at"], r["time"]))
            effects[effect] = {
                "effect_at": first["time"], "verified_at": first["observed_at"],
                "gap_minutes": minute(first["observed_at"]) - start,
            }
        else:
            effects[effect] = {"unverified_minutes": end - start}

    gaps = [x["gap_minutes"] for x in effects.values() if "gap_minutes" in x]
    complete = len(gaps) == len(effects)
    return {
        "state": "verified" if complete else ("partial" if gaps else "unverified"),
        "authorized_at": card["time"], "effects": effects,
        "gap_minutes": max(gaps) if complete else None,
    }


def forwarding(case, task):
    """Exposure ends at recorded removal. Verification can arrive later."""
    created = minute(case["events"]["E5"]["time"])
    deadline = case["deadline_minutes"]
    effect = task.get("effects", {}).get("rule_removed", {})
    if "effect_at" not in effect:
        return {"exposure_minutes": None, "deadline_met": None, "late_minutes": None}
    exposure = minute(effect["effect_at"]) - created
    if exposure < 0:
        raise ValueError("Rule removal precedes creation")
    return {"exposure_minutes": exposure, "deadline_met": exposure <= deadline,
            "late_minutes": max(0, exposure - deadline)}


def replay(case, scenario):
    removed = set(scenario["removed"])
    if not removed <= RESOURCES:
        raise ValueError(f"Unknown resources: {sorted(removed - RESOURCES)}")
    resources = RESOURCES - removed
    requests = {q["id"]: q for q in case["proposals"]}
    if set(requests) != {f"PR{i}" for i in range(1, 9)} or len(case["proposals"]) != 8:
        raise ValueError("Expected exactly PR1 through PR8")
    cards = initial(case, resources)
    history = {d: [card] for d, card in cards.items()}
    available = resources
    for review in sorted(scenario["reviews"], key=lambda r: r["time"]):
        at = review["time"]
        if not minute(case["decision_time"]) <= minute(at) <= minute(case["cutoff"]):
            raise ValueError("Review outside the replay window")
        request = requests[review["proposal"]]
        decision = "D" + request["id"][2:]
        if history[decision][-1]["status"] != "ESCALATE":
            raise ValueError("Only pending decisions can enter review")
        # A named reviewer returns at the scheduled time, outside the fixed-clock test.
        available = available | {review["reviewer"]}
        history[decision].append(decide(case, request, available, at, review))

    recheck = scenario["rule_recheck"]
    passed = check_rule(case, cards["D6"], recheck)
    records = []
    unmatched = []
    for record in scenario["records"]:
        if minute(record["observed_at"]) > minute(case["cutoff"]):
            continue
        authorized = [c for c in history.get(record["decision"], [])
                      if c["status"] == "ALLOW" and c["target"] == record["target"]
                      and minute(c["time"]) <= minute(record["time"])
                      and EFFECTS[c["operation"]].get(record["effect"]) == record["source"]]
        valid_removal = (record["decision"] != "D6"
                         or (passed and recheck["time"] == record["time"]))
        if authorized and valid_removal:
            records.append(record)
        else:
            unmatched.append(record)

    tasks = {d: measure(h, records, case["cutoff"]) for d, h in history.items()}
    return {
        "figure": scenario["figure"], "join": scenario["join"],
        "resources_at_decision": sorted(resources),
        "events_at_decision": sorted(visible(case, resources, case["decision_time"])),
        "events_by_cutoff": sorted(visible(case, resources, case["cutoff"])),
        "automatic": sorted(autonomous(cards)), "history": history,
        "rule_recheck_passed": passed, "unmatched_records": unmatched,
        "tasks": tasks, "forwarding": forwarding(case, tasks["D6"]),
    }


def summarize(result):
    """Project the replay onto the hand-transcribed expectations."""
    history = result["history"]
    tasks = result["tasks"]
    return {
        "automatic": result["automatic"],
        "initial_routes": {d: h[0]["route"] for d, h in history.items()},
        "initial_D3_failures": history["D3"][0]["failed"],
        "review_routes": {d: h[-1]["route"] for d, h in history.items() if len(h) > 1},
        "authorized": {d: t["authorized_at"] for d, t in tasks.items() if "authorized_at" in t},
        "pending": {d: t["pending_minutes"] for d, t in tasks.items() if t["state"] == "pending"},
        "states": {d: t["state"] for d, t in tasks.items()},
        "D5_revocation_gap": (tasks["D5"].get("effects", {})
                              .get("sessions_revoked", {}).get("gap_minutes")),
        "D6_gap": tasks["D6"].get("gap_minutes"),
        **result["forwarding"],
    }
