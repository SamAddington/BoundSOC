"""Equation (3) for fixed proposals, clock, policy and action history."""

from .policy import RESOURCES, initial, autonomous


def single_losses(case):
    before = initial(case, RESOURCES)
    baseline = autonomous(before)
    trials = {}
    for name in sorted(RESOURCES):
        cards = initial(case, RESOURCES - {name})
        after = autonomous(cards)
        trials[name] = {
            "automatic": sorted(after), "lost": sorted(baseline - after),
            "gained": sorted(after - baseline),
            "changes": {d: {"route": c["route"], "failed": c["failed"],
                            "reviewer_available": c["reviewer_available"]}
                        for d, c in cards.items()
                        if any(c[k] != before[d][k] for k in
                               ("route", "failed", "reviewer_available", "missing"))},
        }
    return trials


def verify_subsets(case):
    """Check all one-bit deletions. Transitivity covers all nested pairs."""
    names = sorted(RESOURCES)
    sets = []
    edges = 0
    for mask in range(1 << len(names)):
        resources = frozenset(n for i, n in enumerate(names) if mask & (1 << i))
        allowed = autonomous(initial(case, resources))
        for i, name in enumerate(names):
            if name in resources:
                # Clearing a bit always gives a smaller, already evaluated index.
                added = sets[mask ^ (1 << i)] - allowed
                if added:
                    raise ValueError(f"Removing {name} from {sorted(resources)} "
                                     f"enabled {sorted(added)}")
                edges += 1
        sets.append(allowed)
    return {"configurations": len(sets), "deletions": edges, "expansions": 0}
