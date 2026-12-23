# CF-COMP-SEAM-R1 — run 1 closeout, 2026-12-14

**PASS_BOUNDED_SEAM_QA**, exit 0. User explicitly approved Part 52 diagnostic. One invocation, 30-second cap, standard Python, no dependency installation, API, external service, credentials, live provider, storage configuration or team implementation. No retries. Original run.py modules loaded as libraries only, their main functions not invoked. Local fixture uses synthetic support IDs and charge binding; it does not perform dispatch or consume a real latch. The historical ATED observations are separate mock observations, not correlated to actual K or the capacity slot. The exact fixed profile is three_way, limits (2,3), units (1,1,1), vectors (1,1) for each slot. Original steps produced reserve:0, cut:0, reserve:1, cut:1; C=(0,0), R=(2,2). Archived guard denied a distinct new slot after reserve:2; deny:2 stutter verified. Two ATED candidate calls matched expected and stored rows for obs=136, closed=1 and 0 including reasons. No full re-exploration of either original model.

## Results
| Case | Actual guard | Frame and history |
|---|---|---|
| J1 | ELIGIBLE | no additional charge |
| J2 | DENY_NEW_CUT | no new charge; third slot reserved only |
| J3 | HOLD | partial same-revision support rejected; dirty |
| J4 | HOLD | stale complete publication rejected; dirty |
| J5 | ELIGIBLE | full current support; same exposure |
| J6 | HOLD | wrong slot despite identical contribution |
| J7 | NO_RELEASE | revocation fixture, unchanged exposure |
| J8 | HOLD | both historical records preserved, one reason removed from current historical assessment, independent reason retained; unchanged exposure and fence |

All eight exact expected projections matched. M1 false block J1; M2 false eligibility J3; M3 false eligibility J4; M4 false eligibility J6; M5 J8 retains HOLD but wrongly changes slot-0 residual from (1,1) to (0,0), detected independently of decision. 5/5 selected mutant controls detected. M2/M3 are deliberate coupled publication/consumption faults; not a claim that a lone publication bit defect bypasses an independently revalidating guard. Same-author oracle and fixture; deliberately selected cases, not a general mutation score. M5 is a synthetic wrong accounting update, not an observed product defect. Raw per-event states and comparisons retained in results.json. Local Python isolation flags and read-only copies; not an OS-level network sandbox proof. Frame comparison covers declared phase, c/r, support, version, binding, authority, publication list and history; other original state fields recorded in trace, not a general exhaustive frame proof. All 16 pre-run entries verify after run. Original input ZIP hashes and original code match provenance. No product adoption, no changed approved protocol, no claims of actual concurrency, crash durability, actual credential or time ordering, independent proof of provider history, or real deployment. ELIGIBLE denotes the specified local guard only, not dispatch authorization or a successful effect. D1 OPEN/AC-ATTACH unadopted, B2 HOLD, Stage 6 OPEN, novelty HOLD/REVISE, AI unmeasured, 40/48 FROZEN. Stop this synthetic composition branch under Part 52; future distinct fault-injection question must be scoped and approved separately.
