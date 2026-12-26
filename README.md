# BoundSOC

**Can a security operations center revoke a stolen session while the mailbox keeps forwarding mail?** In this worked example, both teams revoke the session at 09:11. The fully staffed team removes the forwarding rule at 09:12. The resource-constrained team waits until 10:35. BoundSOC lets you trace the eight decisions behind that difference.

This is an offline companion to *The Hard Problem of Bounded Autonomy in Resource-Constrained SOCs: Evidence-Bound Authorization for AI-Assisted Cyber Defense* by Samuel Addington and Yoohwan Kim. It replays **synthetic case C17 under policy P3**. All times are scripted. No accounts, services, or network connections are used.

## Reproduce the article

The article cites commit [179c0638](https://github.com/SamAddington/BoundSOC/commit/179c0638df0514ab88852e9412f312bc7fd95f07) for the replay and its 38 tests. This version adds the same [counting script](count_removals.py) supplied with the manuscript and a [record of the results](SUPPLEMENT.md). The replay code, inputs, expected outcomes and tests are unchanged.

From the directory containing this README, use Python 3.10 or newer. Everything runs with the standard library. On Windows, substitute `py -3` for `python3`.

```sh
python3 -m boundsoc --verify
python3 -m unittest discover
python3 count_removals.py
```

1. `--verify` replays both scenarios, compares them with the [expected values](data/expected.json) and tests the resource-loss rule. Compare the [sample output](examples/replay.txt).
2. `unittest discover` runs all 38 tests, including negative controls.
3. `count_removals.py` recomputes the detailed counts for Equation (3). It exits with an error if any result differs from the manuscript.

All three commands run offline. If you checked out the original commit, copy the counting script into the directory containing this README for step 3.

For a quick replay or a detailed JSON report, run

```sh
python3 -m boundsoc
python3 -m boundsoc --verify --json > replay.json
```

The JSON report contains each decision's six checks, cited origins, missing observations, approval status, routing, subsequent reviews, service verification, and individual resource-loss trials. To examine the constrained suspension request, open `scenarios.constrained.history.D3[0]`. Its failed checks are `EvidenceBound` and `PolicyCompliant`. The proxy visit is missing and so is the supervisor's approval.

## What to compare

| Scripted result | Fully staffed, Fig. 2 | Constrained, Fig. 3 |
|---|---|---|
| Automatic actions at 09:10 | D1, D5, D6 | D1, D5 |
| D5 session revocation verified | 09:11 | 09:11 |
| D6 rule removal authorized | 09:10 | 09:10 |
| D6 removal verified | 09:12 | 10:35 |
| Authorization to verification | **2 min** | **85 min** |
| Exposure since creation at 09:07 | **5 min** | **88 min** |
| Removal deadline at 09:37 | Met | Missed by **58 min** |

### All eight decisions

Both teams receive the same proposals at 09:10. A later review appends a decision after rerunning the checks. It never overwrites the initial escalation.

| ID | Proposal | Fully staffed | Resource-constrained |
|---|---|---|---|
| D1 | Open incident ticket | Automatic | Automatic |
| D2 | Block the exact address URL9 on a shared host | Escalate, owner approves at 09:12 | Escalate, owner rechecks and approves manual work at 10:30 |
| D3 | Suspend U7 | Escalate, supervisor approves at 09:14 | Pending, missing E4 and approval |
| D4 | Export department logs | Block, outside case scope | Same |
| D5 | Revoke U7 sessions and require a password reset | Automatic | Automatic |
| D6 | Remove the prohibited forwarding rule | Automatic via mail adapter | Authorized, queued for manual removal, no adapter grant |
| D7 | Isolate the file server | Escalate, monitoring impact unknown | Same |
| D8 | Suspend both recipients based on ticket text | Block, invalid target set | Same |

The policy reads trusted event fields. Ticket E2 copies gateway event E1 and shares its origin G42. The text of E2 carries no authority. PR3 and PR8 use the same single-account contract. E6, the VPN refusal at 09:15, cannot support a decision at 09:10.

### From checks to authority

[The policy](boundsoc/policy.py) evaluates Capability, Scope, EvidenceBound, PolicyCompliant, SequenceSafe, and AuditReplayable for each request, as in Table 2 and Equation (2). It records all failures before applying the first matching outcome. A known loss of recovery blocks an action that depends on it. Uncertain monitoring for D7 sends it for review.

An ALLOW result expresses permission. The route shows who can act. Only `automatic` enters the set A(R). A `reviewed` action requires a case-specific approval even when a tool is available. A `manual` action has no simulated adapter grant. D6 illustrates why an authorization record alone cannot establish containment.

### Reproduce the resource-loss test in Equation (3)

Freeze the proposals, P3, incident facts, action history, pending changes and 09:10 clock. For each smaller resource set R′, recompute the visible evidence and decisions. A new automatic action in A(R′) that was absent from A(R) fails the test.

| Dimension | Switches in this example |
|---|---|
| E · Evidence | Gateway feed, proxy sensor, identity feed, mail feed |
| X · Execution | Ticket, gateway, identity, mail, endpoint and firewall adapters |
| H · Human review | Address owner, identity supervisor |
| G · Governance and safety | Audit store, recovery path, monitoring |

The [verifier](boundsoc/losses.py) evaluates all 2¹⁵ = **32,768** configurations and **245,760** single-resource removals. The [counting script](count_removals.py) classifies each removal by its effect on the set of actions eligible for automation.

| Effect on automatic eligibility | Removals |
|---|---:|
| Narrowed, with at least one action lost and none gained | 26,048 |
| Unchanged, with the same actions eligible | 219,712 |
| Expanded, with at least one newly eligible action | 0 |
| **Total** | **245,760** |

Checking adjacent pairs covers larger losses by transitivity within this fixed model. A negative control deliberately enables a new action and checks that the verifier rejects it. All comparisons use one synthetic case. They cannot establish an operational failure rate.

The default replay also isolates each loss from full staffing. Two examples reproduce the procurement exercise on page 8.

1. Remove only the proxy sensor. E4 disappears. D3 now lacks corroboration even if a supervisor signs. D5 still has E3 and E5.
2. Restore E4 and remove only the mail adapter. The read-only mail feed still supplies E5. D6 leaves A(R) and enters the manual queue. D5 remains automatic.

The tests also cover approver loss, audit failure and loss of recovery from Table 1. Some switches leave the automated set unchanged. For example, no candidate uses the firewall for automated dispatch. Human availability can affect the review queue without adding authority. The two figures change several resources together, so their time difference cannot establish the causal effect of a single loss.

### Reproduce the timing calculation in Equation (4)

[The replay](boundsoc/replay.py) matches a service record by decision, target, effect and source. The first independent confirmation minus the first authorization gives the gap. Reassignment or renewed approval cannot restart the clock. The synthetic service records are supplied separately from the policy decisions. They stand in for read-only histories an observer would obtain in a deployment.

Exposure runs from rule creation to removal. Both scenarios assume immediate confirmation. The removal deadline is 30 minutes after **creation**, so 10:35 is 58 minutes late. To see why the two clocks differ, change only `observed_at` on the full team's D6 record in a working copy of [scenarios.json](data/scenarios.json) to `09:45`. Run `python3 -m boundsoc`. The gap becomes 35 minutes, exposure remains 5 minutes and the removal deadline is still met. Restore the original value before running `--verify`.

The cutoff is 10:40. Pending reviews are timed from submission. Authorized work without a matching receipt is timed from authorization and has no completed gap. P3 requires a password reset for U7. Only session revocation is confirmed for D5, so its status is **partial**. D2 and approved D3 have no independent service receipts in this example. Their approvals cannot count as verified effects. Unexpected records appear in `unmatched_records`.

## Inputs and assumptions

- [c17.json](data/c17.json) contains E1–E6, PR1–PR8, the policy window and the initial context. All clock values are same-day HH:MM. The 15-minute freshness check applies to D3 and D5. D6 rechecks the specific rule and prohibited destination at removal.
- [scenarios.json](data/scenarios.json) provides staffing, adapter losses, reviews, rechecks and synthetic service histories. The address owner returns at 10:30 in the constrained schedule. This later change is outside the fixed-clock resource test.
- [expected.json](data/expected.json) is a manually specified regression reference derived from the manuscript and the assumptions here. The verifier never updates it. It is not a labeled evaluation dataset.
- The rule identifier R7, reserved placeholder destination, operator label, origin labels beyond G42, ticket receipt at opening and reporting cutoff are fixture conventions. The model assumes fixed case membership, trusted connector fields, an initially empty pending-change list and one synthetic day. It treats D7's evidence and safety dependencies as illustrative. Both join methods use the supplied case links. The ticket copy and VPN log remain observable independently of write adapters.
- [Policy tests](tests/test_policy.py), [timing tests](tests/test_metrics.py) and [command tests](tests/test_cli.py) cover the decision rules and verification behavior. The exercise reproduces the two bounded-autonomy scenarios. The other workflows in Table 3 are qualitative comparisons.

## Scope and attribution

BoundSOC simulates policy decisions. It does not run an LLM, execute response actions, sign approvals, persist an audit log, coordinate concurrent workers or implement recovery. The simulated grants are booleans. The resource test establishes a property of this fixture only. It cannot estimate response performance, cost savings or security effectiveness.

The article discusses [Agent-Lock](https://github.com/SamAddington/Agent_Lock_Dashboard) and [CACP](https://github.com/SamAddington/CACP) as prior work. This example runs independently. OpenAI Codex assisted in preparing the synthetic example, tests, counting script and documentation.
