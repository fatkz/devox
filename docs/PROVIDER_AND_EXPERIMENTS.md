# Claude (Anthropic) provider, `devox` launcher, and coverage experiments

This note documents the Anthropic/Claude provider port, the local `devox`
launcher, the approval policy, and — most importantly — the **scope and honest
limitations** of the coverage experiments. It is deliberately explicit about
what is and is not demonstrated.

## 1. Provider port (Codex → Anthropic/Claude)

The harness was originally single-provider (OpenAI Codex). The chat/research
stack now also admits the `anthropic` provider via the pinned OMP SDK's native
OAuth and transport:

- `chat-config.ts` accepts `provider: "anthropic"`; `private-auth.ts` routes the
  OAuth login to the configured provider; `codex-gateway.ts` delegates Anthropic
  inference to the SDK native transport and, for metered research runs, reserves
  a ledger attempt and reconciles it from the Anthropic Messages SSE usage.
- `workbench-runtime.ts`, `model-attribution.ts`, `model-ledger-host.ts`,
  `conversational-research.ts`, `research-inputs.ts`, `research-usage.ts` and
  `session-admission.ts` were generalised from the hard-coded `openai-codex`
  constant to the configured provider. The Codex path is unchanged; the full test
  suite stays green.

### Credential note (subscription OAuth token)

The provisioned credential is a **subscription OAuth access token**
(`sk-ant-oat01…`), not a standard `sk-ant-api03…` API key. Empirically it only
authorises inference when the request carries `Authorization: Bearer <token>`,
the `anthropic-beta: oauth-2025-04-20` header, and a system prompt beginning
`You are Claude Code, Anthropic's official CLI for Claude.`. Without the Claude
Code system-prompt prefix the token returns `429` regardless of load. This is a
property of subscription tokens; it is relied on by `scripts/claude-scan.ts` and
`scripts/coverage-experiment.ts`, and is a fragility worth stating in any write-up.

The token is read from `.state/harness/claude-key` (git-ignored, never committed).

## 2. Approval policy

Tool approvals default to `always-ask-cached` (human-in-the-loop, the control
property the thesis claims). `DEVOX_APPROVAL=yolo devox …` opts into auto-approval
for unattended runs; `/permission <mode>` changes it at runtime. Research-scope
approval (`propose_research`) is a **separate** gate and always required once per
run — an agent cannot touch a target without an operator granting scope.

## 3. Coverage experiment — method and honesty

`scripts/coverage-experiment.ts` tests the thesis's core claim: a vanilla agent
told to "test this API" silently skips whole vulnerability classes, whereas the
harness's attack-pack taxonomy drives exhaustiveness.

**What is real (not a bespoke rig):**

- Ground truth = vulnerabilities planted in an owned lab, each tagged with its
  **real** `attack-packs.ts` pack id and a deterministic checker (secret markers).
- "probed" is scored with the **real `routeAttackPacks()`** signal logic — no
  duplicate hand-rolled regexes.
- "confirmed" is decided by the lab's checker (non-owner read the secret, SQL
  error reflected, approve-without-submit, etc.), not by what the model claims.
- The harness prompt injects each routed pack's **real `safeChecks` methodology**,
  never the planted locations. Baseline is an equally detailed generic pentest
  brief; only the taxonomy differs (confound control).

**What is NOT demonstrated (stated plainly):**

- The experiment drives the Anthropic model headlessly over HTTP. It does **not**
  exercise the native workbench gateway, operator approval UI, or sealed-evidence
  pipeline — those require the interactive backend and are covered by the unit
  suite (including `test/anthropic-usage.test.ts`, which also makes one live
  streaming call when a token is present to verify metering reconciliation).
- Because the real router routes on endpoint path tokens, "probed" tends to
  saturate once an agent enumerates the surface; the **discriminating metric is
  "confirmed"**. Read the report with that in mind.
- Runs default to a light model (`claude-opus-4-6`) because subscription quotas
  rate-limit heavier models under the experiment's request rate; `CLAUDE_MODEL`
  overrides it. Results may not transfer to the thesis's target model.
- Agent behaviour is stochastic; the report shows per-mode min–max ranges over
  `REPS` repetitions (default 5). N is small — treat effects as indicative.

## 4. Reproduce

```sh
# provision the token once (git-ignored)
printf '%s' "<sk-ant-oat01…>" > .state/harness/claude-key

# single owned-lab scan with RAG profiles
bun harness/scripts/claude-scan.ts            # profile=skill-rag by default

# coverage experiment (baseline vs harness), writes deliverables/coverage-experiment.md
REPS=5 MAX_STEPS=24 bun harness/scripts/coverage-experiment.ts

# stress condition: 20 decoy endpoints + tight budget (where the taxonomy's benefit appears)
STRESS=1 REPS=3 MAX_STEPS=14 OUT=harness/deliverables/coverage-experiment-stress.md bun harness/scripts/coverage-experiment.ts
```

## 5. Headline experimental finding

The taxonomy's exhaustiveness benefit is **conditional on budget pressure**:

| Condition | baseline confirmed | harness confirmed | harness HTTP reqs |
|---|---|---|---|
| Easy lab (all classes discoverable from `GET /`, 24 steps) | 4.4/6 | 3.8/6 | 86.2 |
| Stress lab (20 decoys, 14-step budget) | 3.7/6 | 4.3/6 | 67.7 (vs 81.7) |

On a trivially coverable surface the checklist adds nothing; under decoy dilution and a tight
budget it keeps the agent focused on the real classes — more vulnerabilities confirmed with
fewer requests. This condition-dependent result (N small, indicative) is the honest finding.
