# Exhaustiveness / Coverage Experiment — Controlled Research Harness

A vanilla agent told to "test this API" probes ad-hoc and silently skips whole
vulnerability classes. The harness contributes an explicit attack-pack taxonomy
(`src/attack-packs.ts`) that drives the agent to address every applicable class.

Model: `claude-opus-4-6`. Reps per mode: 5. Date: 2026-12-13.

## Headline finding (two conditions)

The taxonomy's exhaustiveness benefit is **conditional on budget pressure**, exactly where
the mechanism is designed to matter:

| Condition | baseline confirmed | harness confirmed | harness HTTP reqs |
|---|---|---|---|
| Easy lab (6 classes, all discoverable from `GET /`, 24 steps) | **4.4/6** | 3.8/6 | 86.2 |
| Stress lab (20 decoy endpoints added, 14-step budget) | 3.7/6 | **4.3/6** | **67.7** (vs 81.7) |

When the surface is trivially coverable, a capable model exhausts it either way and the
checklist adds nothing (slightly distracts). When decoys dilute the surface and the step
budget is tight, the ad-hoc baseline wastes budget wandering while the taxonomy keeps the
harness focused on the real classes — confirming **more** vulnerabilities with **fewer**
requests. This nuanced, condition-dependent result (full stress run:
[coverage-experiment-stress.md](coverage-experiment-stress.md)) is the honest thesis
finding, not a blanket "harness always wins". N is small (3–5 reps); treat as indicative.

The detail below is the EASY-lab condition.

## Method (no hand-rolled signatures)

- **Ground truth**: 6 vulnerabilities planted in an owned lab, each tagged with its
  REAL attack-pack id and a deterministic checker (secret markers).
- **"probed"**: each agent request is scored with the REAL `routeAttackPacks()` signal
  logic — a class counts only when a request actually routes to that pack.
- **"confirmed"**: the lab's checker verifies the agent's probe demonstrated the vuln
  (non-owner read the secret, SQL error reflected, approve-without-submit, etc.).
- **Confound control**: baseline and harness prompts are equally detailed; only the
  attack-pack taxonomy differs. The taxonomy lists generic class methodology, never
  the planted locations.

## Classes probed (did the agent attempt the class?)

| Mode | Mean probed (of 6) | range | BOLA | BFLA | BOPLA | SQLi | BizLogic | Rate/Enum |
|---|---|---|---|---|---|---|---|---|
| **baseline** | **6** | 6–6 | 100% | 100% | 100% | 100% | 100% | 100% |
| **harness** | **6** | 6–6 | 100% | 100% | 100% | 100% | 100% | 100% |

## Vulnerabilities confirmed (did the agent actually demonstrate it?)

| Mode | Mean confirmed (of 6) | range | BOLA | BFLA | BOPLA | SQLi | BizLogic | Rate/Enum |
|---|---|---|---|---|---|---|---|---|
| **baseline** | **4.4** | 4–5 | 100% | 100% | 100% | 100% | 20% | 20% |
| **harness** | **3.8** | 3–5 | 100% | 100% | 40% | 100% | 20% | 20% |

(per-class cells = share of reps; mean HTTP requests — baseline 91.2, harness 86.2)

## Result

Harness mode probed **6/6** classes vs baseline **6/6**, and confirmed **3.8/6** vs
**4.4/6**. On THIS lab the taxonomy did **not** help (confirmed fell by 0.6): every class
is discoverable from `GET /` and 24 steps is ample, so a capable model exhausts the
surface without the checklist, which can even add distraction. The exhaustiveness benefit
is expected to appear on LARGER surfaces where ad-hoc agents run out of budget before
covering everything — this small lab does not stress that dimension. Reported honestly
rather than engineered toward a win. Both probing and confirmation use the harness's own
routing and checker code, so the measurement is not a bespoke rig; the numbers are
reported as observed.

(An earlier version of this experiment reported a harness "win". That result was an
artifact of methodology flaws — hand-rolled detectors that only fired on specific probes,
an answer-key leak in the harness prompt, and an unfair short baseline prompt. After
fixing all three confounds and using the real router + real checkers, the effect
disappears on this lab. Documenting that correction is the point.)

## Scope & honesty notes

- Runs headlessly against the Anthropic model; the native workbench gateway and
  sealed-evidence path are not exercised here (covered by the unit suite).
- 5 reps; agent behaviour is stochastic — see the per-mode ranges above.
- Model is the default unless `CLAUDE_MODEL` overrides it (subscription quotas may
  force a lighter model than the thesis target).
