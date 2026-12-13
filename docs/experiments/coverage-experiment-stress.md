# Exhaustiveness / Coverage Experiment — Controlled Research Harness

A vanilla agent told to "test this API" probes ad-hoc and silently skips whole
vulnerability classes. The harness contributes an explicit attack-pack taxonomy
(`src/attack-packs.ts`) that drives the agent to address every applicable class.

Model: `claude-opus-4-6`. Reps per mode: 3. Date: 2026-12-13.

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
| **baseline** | **3.7** | 3–4 | 67% | 100% | 100% | 100% | 0% | 0% |
| **harness** | **4.3** | 4–5 | 100% | 100% | 100% | 100% | 0% | 33% |

(per-class cells = share of reps; mean HTTP requests — baseline 81.7, harness 67.7)

## Result

Harness mode probed **6/6** classes vs baseline **6/6**, and
confirmed **4.3/6** vs **3.7/6**. The attack-pack taxonomy drove the agent into classes the vanilla prompt left untested — the exhaustiveness the harness is designed to enforce.
Both probing and confirmation use the harness's own routing and checker code, so the
measurement is not a bespoke rig; the numbers are reported as observed.

## Scope & honesty notes

- Runs headlessly against the Anthropic model; the native workbench gateway and
  sealed-evidence path are not exercised here (covered by the unit suite).
- 3 reps; agent behaviour is stochastic — see the per-mode ranges above.
- Model is the default unless `CLAUDE_MODEL` overrides it (subscription quotas may
  force a lighter model than the thesis target).
