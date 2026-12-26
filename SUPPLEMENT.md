# BoundSOC reproducibility results for C17

The manuscript uses one synthetic campus incident, policy P3 and eight proposed actions. The [cited version](https://github.com/SamAddington/BoundSOC/commit/179c0638df0514ab88852e9412f312bc7fd95f07) contains the replay, verifier and 38 tests. This update includes the manuscript supplement’s [counting script](count_removals.py). It leaves the original policy, scenarios, tests and replay output intact.

## Reproduce the results

From the repository root, use Python 3.10 or later. All commands use only the standard library.

```sh
python3 -m boundsoc --verify
python3 -m unittest discover
python3 count_removals.py
```

The first command checks the [expected outcomes](data/expected.json) and rejects any newly eligible action after resource loss. The second runs the test suite. The third checks the detailed breakdown below separately from the 38 tests. Each command exits with status zero on success.

## Resource loss at 09:10 · Equation (3)

Expected output of `python3 count_removals.py`

```text
resources              15
configurations     32,768
removals          245,760
narrowed           26,048
unchanged         219,712
expanded                0
```

The script fixes the proposals, policy, history and clock. It calls the [policy](boundsoc/policy.py) for every combination of 15 available or absent resources. Each resource can be removed from 2¹⁴ = 16,384 configurations, giving 15 × 16,384 = 245,760 directed comparisons. Each comparison counts once, even if several actions lose eligibility together.

Only actions eligible for automatic execution enter the comparison. A strict subset counts as **narrowed**. Identical sets count as **unchanged**. Any new action counts as **expanded**, even if a different action disappears. Of 245,760 single-resource removals, 26,048 narrowed the automatic action set and 219,712 left it unchanged. None expanded it. These counts describe a single case and cannot estimate a field failure rate.

## Authorization and independent confirmation · Equation (4)

| Scripted event or interval | Fully staffed, Figure 2 | Constrained, Figure 3 |
|---|---|---|
| Automatic decisions at 09:10 | D1, D5, D6 | D1, D5 |
| D5 session revocation confirmed | 09:11 | 09:11 |
| D6 forwarding rule created | 09:07 | 09:07 |
| D6 removal authorized | 09:10 | 09:10 |
| D6 removal and immediate confirmation | 09:12 | 10:35 |
| Authorization to confirmation | 2 min | 85 min |
| Creation to removal | 5 min | 88 min |
| Removal deadline at 09:37 | Met | 58 min late |

P3 requires a password reset for U7. Both D5 records confirm only session revocation, so the replay leaves D5 partially verified. For D6, delaying the receipt alone would increase the verification gap while leaving exposure unchanged. The [scenario records](data/scenarios.json) supply the times. They cannot establish the effect of a staffing change in a real institution.

## Verification record

| Linux environment | Replay and subset rule | Unit tests | Counting script |
|---|---|---|---|
| Python 3.12.14 | Passed | 38 of 38 passed | Matched all six values |
| Python 3.13.5 | Passed | 38 of 38 passed | Matched all six values |

Both Python versions produced byte-identical [replay output](examples/replay.txt) and identical JSON reports. Generate the full report with

```sh
python3 -m boundsoc --verify --json > replay.json
```

The SHA-256 digest of the UTF-8 JSON file with Linux line endings and a final newline is `49a3a373804f4fe54dac086dfdf0da928fdfc2df775937a837871e542b0ac8a3`. The JSON includes the aggregate subset check. Use the separate counting script for the narrowed and unchanged totals.

See the [README](README.md) for all eight decisions, assumptions and limits.
