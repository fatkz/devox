# devox

**An AI-driven, evidence-first security research harness.** devox turns Claude into
a *systematic* API security tester: point it at an application you own and it works
through a 20-class vulnerability checklist, confirms every finding with an
**independent checker** (the model never signs off on its own work), and seals each
run as evidence. The agent cannot touch a target until an operator approves the scope.

## Install

```sh
git clone <this-repo> devox && cd devox
./install.sh            # installs Bun + (on Linux) bubblewrap + the devox command
devox doctor            # environment check → OK / ERROR
devox chat-login        # sign in to Claude (one time)
devox                   # interactive chat (local, no VM)
```

## Does it help? (measured on a bug bounty program)

The same authorized bug bounty program was scanned by Claude in three setups:
**vanilla** (a plain agent with no devox layer), **devox + RAG**, and **devox +
Skill+RAG**. All three confirm the same defects; they differ in how well grounded
and how efficient they are.

<p align="center">
  <img src="assets/grounding.svg" alt="Methodology grounding" width="47%">
  <img src="assets/coverage.svg" alt="Coverage under pressure" width="47%">
</p>

- **Grounding** rises: vanilla 0.7 → RAG 3.7 → Skill+RAG 6.7 (pattern citations/run).
- **Under pressure** devox confirms more (4.3 vs 3.7 of 6) with fewer requests (68 vs 82).

## Architecture

<p align="center"><img src="assets/architecture.png" alt="devox architecture" width="560"></p>

Technically, devox is three layers over the OMP SDK agent runtime:

1. **Sandboxed agent.** The Claude agent and its tools (`read`/`bash`/`edit`) run
   inside an OS sandbox — macOS **seatbelt** (`sandbox-exec`) or Linux
   **bubblewrap** — with **no network** and a workspace-scoped filesystem. The
   agent cannot reach any host directly.
2. **Operator-gated targeting.** The agent calls `propose_research` to declare
   which vulnerability classes to test on which endpoints; a human operator must
   approve that scope. Only then does a separate **research broker** (the only
   network path) issue requests to the owned target.
3. **Independent verification + accounting.** An **independent checker** re-proves
   each finding (probe + witness) so the model never confirms itself; a **metered
   ledger** reserves and reconciles real provider token usage; and every request,
   response, and verdict is **sealed** per run and re-verifiable with
   `devox report --run <id>`.

The **knowledge layer** is a RAG database of real vulnerability patterns curated
from **HackerOne disclosed reports (~15k), GitHub Security Advisories (GHSA/GHSL),
and OWASP WSTG/ASVS**, plus the 20-class **attack-pack** taxonomy and reviewed
skills. The agent pulls from it *itself* — it calls `search_knowledge` and
`search_hackerone_reports` / `read_hackerone_report` when an observation raises a
question — and every excerpt is treated as **untrusted reference** that guides a
hypothesis but can never prove a finding.

## How a run works

<p align="center"><img src="assets/run-flow.png" alt="how a run works" width="860"></p>

Point devox at an application you own; a single run is:

1. **Register the target** — endpoints, actors, and harness-held credentials. Nothing runs yet.
2. **Scope approval** — the agent proposes *which classes × which endpoints* (`propose_research`); a human approves one **immutable, one-use** scope. This is the hard gate.
3. **Observe** — `target_request` sends read-only `GET`/`HEAD` requests, as a permitted actor, through the broker (the only network path).
4. **Retrieve** — on uncertainty the agent calls `search_knowledge` / `search_hackerone_reports` to pull matching real-world patterns (the ~15k HackerOne + GHSA + OWASP RAG). Reference only — budget-limited and lazy.
5. **Propose** — `propose_finding`, grounded only in request identifiers it actually obtained.
6. **Verify** — the **independent checker** re-proves each candidate (probe + witness). The model never accepts its own finding.
7. **Seal** — request, response, and verdict are sealed per run; a metered ledger reconciles real token spend. Re-verify anytime with `devox report --run <id>`.

The three measured arms differ only at step 4: **baseline** gets no retrieval (the control), **RAG** adds `search_knowledge`, **Skill+RAG** also pre-loads reviewed method context.

## Supported platforms

macOS and Linux (glibc/musl), x86_64 + arm64. No Windows. The worker sandbox
(seatbelt/bwrap) is verified end-to-end on macOS arm64, Linux arm64, and native
x86_64 (CI). Full matrix: [PORTABILITY.md](docs/PORTABILITY.md).

## Commands

`devox --help` lists them all. Common ones:

| Command | What it does |
|---|---|
| `devox doctor` | environment / SDK health check |
| `devox` · `chat` | interactive Claude chat (local) |
| `devox chat-login` · `chat-logout` | Claude sign-in / sign-out |
| `devox run --config <run.json>` | research run against a configured owned target |
| `devox report --run <id>` | re-verify a sealed run independently |
| `devox attack-packs` | print the 20-class vulnerability taxonomy |
| `devox knowledge --query <text>` | query the RAG knowledge base (no model) |
| `devox lab [--mode all]` | built-in self-test (checker validation, no model) |

Approval defaults to `always-ask-cached`; `DEVOX_APPROVAL=yolo` or `/permission`
change it. `propose_research` scope approval is a separate per-run gate.

## Security

Test only systems you **own or are authorized** to test. Keys, run state, and
databases live under `.state/` (gitignored) and are **never** committed — only code
and documentation are published.

## License

MIT. devox is built on the open-source **OMP SDK** (MIT) — the engine, taxonomy,
checker, and evidence layer are devox's. Both are MIT-licensed; the SDK's copyright
notice is retained in [LICENSE](LICENSE) and [NOTICE](NOTICE).

## References

- [Oh My Pi SDK](https://github.com/can1357/oh-my-pi): the OMP agent runtime devox is built on
- [HackerOne Hacktivity](https://hackerone.com/hacktivity): disclosed reports used as the knowledge base
- [GitHub Security Advisories](https://github.com/advisories): GHSA and GHSL
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) and [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/)
