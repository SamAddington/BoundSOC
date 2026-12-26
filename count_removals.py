"""Supplement to BoundSOC 179c0638. Recompute the C17 breakdown for Eq. (3).

Run python3 count_removals.py in the extracted BoundSOC directory. The
published policy and replay modules supply the inputs and decisions. This
additional script counts the outcomes of directed single-resource deletions.
"""

from collections import Counter
from itertools import combinations

from boundsoc.policy import RESOURCES, autonomous, initial
from boundsoc.replay import read


def count(case):
    names = sorted(RESOURCES)
    sets = {}
    totals = Counter()
    # Visit smaller sets first so every deletion has already been evaluated.
    for size in range(len(names) + 1):
        for members in combinations(names, size):
            available = frozenset(members)
            before = autonomous(initial(case, available))
            sets[available] = before
            for lost in members:
                after = sets[available - {lost}]
                if after - before:
                    # Any newly eligible action violates Eq. (3), even in a swap.
                    totals["expanded"] += 1
                elif after < before:
                    totals["narrowed"] += 1
                else:
                    totals["unchanged"] += 1
    return {
        "resources": len(names),
        "configurations": len(sets),
        "removals": sum(totals.values()),
        "narrowed": totals["narrowed"],
        "unchanged": totals["unchanged"],
        "expanded": totals["expanded"],
    }


if __name__ == "__main__":
    results = count(read("c17.json"))
    for label, number in results.items():
        print(f"{label:16} {number:>8,}")
    expected = dict(resources=15, configurations=32768, removals=245760,
                    narrowed=26048, unchanged=219712, expanded=0)
    if results != expected:
        raise SystemExit("The calculated counts differ from the C17 manuscript.")
