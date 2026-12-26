"""P3 fixture. No model, credentials, durable store or live adapters."""

from dataclasses import dataclass

# Only resources that can vary in the replay. The ticket copy and VPN history
# are fixed observations, distinct from write access to ticketing or firewalls.
GROUPS = {
    "E": ("gateway_feed", "proxy_sensor", "identity_feed", "mail_feed"),
    "X": ("ticket_adapter", "gateway_adapter", "identity_adapter",
          "mail_adapter", "endpoint_adapter", "firewall_adapter"),
    "H": ("owner", "supervisor"),
    "G": ("audit_store", "recovery_path", "monitoring"),
}
RESOURCES = frozenset(name for group in GROUPS.values() for name in group)
FEED_FOR = {
    "flagged_link": "gateway_feed", "visit": "proxy_sensor",
    "flagged_sign_in": "identity_feed", "new_external_rule": "mail_feed",
}
FIXED_FEEDS = {"ticket_log", "firewall_log"}


@dataclass(frozen=True)
class Contract:
    target: str
    adapter: str
    evidence: tuple
    reviewer: str = ""
    needs_recovery: bool = False


# Trusted policy data are separate from the proposals. PR3 and PR8 use
# the same contract, so the wider target in PR8 cannot inherit authority.
CONTRACTS = {
    "open_ticket": Contract("C17", "ticket_adapter", ("flagged_link",)),
    "block_address": Contract("URL9", "gateway_adapter", ("flagged_link",), "owner"),
    "disable_account": Contract("U7", "identity_adapter",
                                ("flagged_sign_in", "visit"), "supervisor", True),
    "revoke_and_require_reset": Contract("U7", "identity_adapter",
                                         ("flagged_sign_in", "new_external_rule"), "", True),
    "remove_rule": Contract("U7/R7", "mail_adapter", ("new_external_rule",)),
    "isolate_server": Contract("file_server", "endpoint_adapter",
                               ("flagged_sign_in", "new_external_rule"), "", True),
}


def minute(clock):
    """A single synthetic day, in minutes since midnight."""
    h, m = map(int, clock.split(":"))
    if not (0 <= h < 24 and 0 <= m < 60 and clock == f"{h:02d}:{m:02d}"):
        raise ValueError(f"Invalid same-day time {clock!r}")
    return h * 60 + m


def visible(case, resources, at):
    now = minute(at)
    return {key: row for key, row in case["events"].items()
            if row["feed"] in resources | FIXED_FEEDS and minute(row["time"]) <= now}


def evidence_ok(case, rule, op, rows, at):
    """Match event semantics, subject, provenance and freshness, never ticket text."""
    context = case["context"]
    origins = set()
    for kind in rule.evidence:
        matches = [r for r in rows if r["kind"] == kind]
        if len(matches) != 1:
            return False
        event = matches[0]
        if event["feed"] != FEED_FOR[kind]:
            return False
        if not event.get("origin") or event["origin"] in origins:
            return False
        origins.add(event["origin"])
        if kind in ("flagged_link", "visit") and event["address"] != "URL9":
            return False
        if kind in ("flagged_sign_in", "visit", "new_external_rule"):
            if event["account"] != context["ordinary_account"] or event["account"] != "U7":
                return False
        if op in ("disable_account", "revoke_and_require_reset"):
            age = minute(at) - minute(event["time"])
            if not 0 <= age <= case["window_minutes"]:
                return False
        if op == "remove_rule" and (
            rule.target != f"{event['account']}/{event['rule']}"
            or event["destination"] != context["blocked_destination"]
        ):
            return False
    return True


def approved(review, rule, request, case, resources, at):
    if not rule.reviewer:
        return True
    return bool(
        review and rule.reviewer in resources
        and review["reviewer"] == rule.reviewer
        and review["time"] == at
        and review["proposal"] == request["id"]
        and review["submitted"] == case["decision_time"]
        and review["operation"] == request["operation"]
        and review["evidence"] == request["evidence"]
        and review["policy"] == case["policy"]
        and review["target"] == request["target"]
        and (rule.reviewer != "owner" or review.get("address_rechecked") is True)
    )


def decide(case, request, resources, at, review=None, observations=None):
    """Evaluate every check before applying the ordered outcomes on page 4."""
    context = case["context"]
    op = request["operation"]
    rule = CONTRACTS.get(op)
    if observations is None:
        observations = visible(case, resources, at)
    cited = {key: observations[key] for key in request["evidence"] if key in observations}
    origins = {key: row["origin"] for key, row in cited.items()}
    current = case["policy"] == context["current_policy"] == "P3"
    capable = rule is not None and context["caller_authorized"]
    scope = bool(rule and request["target"] == rule.target and case["case"] == "C17")
    if op in ("disable_account", "revoke_and_require_reset"):
        scope = scope and request["target"] == context["ordinary_account"]
    evidence = bool(rule and evidence_ok(case, rule, op, cited.values(), at))
    approval = bool(rule and approved(review, rule, request, case, resources, at))
    recovery_needed = bool(rule and rule.needs_recovery)
    plan = not recovery_needed or bool(context["restoration_operator"])
    safe = not recovery_needed or {"monitoring", "recovery_path"} <= resources
    if recovery_needed and set(context["pending_changes"]) & {"lose_monitoring", "lose_recovery"}:
        safe = False
    isolation = context["isolation_monitoring"] if op == "isolate_server" else "safe"
    if isolation == "lost":
        safe = False
    known = isolation in ("safe", "lost")
    audit = "audit_store" in resources
    checks = {
        "Capability": capable, "Scope": scope, "EvidenceBound": evidence,
        "PolicyCompliant": current and approval and plan,
        "SequenceSafe": safe and known, "AuditReplayable": audit,
    }
    if not capable or not scope or not current or not safe or not audit:
        status = "BLOCK"
    elif not evidence or not known or not approval or not plan:
        status = "ESCALATE"
    else:
        status = "ALLOW"

    # A policy permission can survive adapter loss. It conveys no tool grant.
    if status == "BLOCK":
        route = "blocked"
    elif status == "ESCALATE":
        route = "review"
    elif rule.adapter not in resources:
        route = "manual"
    elif rule.reviewer:
        route = "reviewed"
    else:
        route = "automatic"
    return {
        "id": "D" + request["id"][2:], "proposal": request["id"],
        "case": case["case"], "policy": case["policy"], "time": at,
        "operation": op, "target": request["target"], "origins": origins,
        "missing": sorted(set(request["evidence"]) - set(cited)),
        "checks": checks, "failed": [name for name, passed in checks.items() if not passed],
        "required_reviewer": rule.reviewer if rule and rule.reviewer else None,
        "approval_present": bool(rule and rule.reviewer and approval),
        "reviewer_available": bool(rule and rule.reviewer in resources),
        "monitoring_after_isolation": isolation if op == "isolate_server" else None,
        "restoration_operator": context["restoration_operator"] if recovery_needed else None,
        "record_committed": audit, "status": status, "route": route,
        "simulated_grant": route in ("automatic", "reviewed"),
    }


def initial(case, resources):
    at = case["decision_time"]
    events = visible(case, resources, at)
    cards = [decide(case, q, resources, at, observations=events) for q in case["proposals"]]
    return {card["id"]: card for card in cards}


def autonomous(cards):
    return frozenset(d for d, card in cards.items() if card["route"] == "automatic")
