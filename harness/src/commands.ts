import { Database } from "bun:sqlite";
import { join } from "node:path";
import { loadConfig, parseConfig, publicConfig } from "./config";
import { executeResearch, executeValidation } from "./controller";
import { startLab, type LabMode } from "./lab";
import { KnowledgeCatalog } from "./knowledge";
import { runDirectory, verifyRun } from "./report";
import { inside, newId, readProject, sha256, writeJson } from "./paths";
import type { Profile } from "./types";
import { loadPilotCorpus, publishPilotSkills, runKnowledgePilot, writePilotArtifacts } from "./pilot";
import { runSmoke } from "./smoke";
import { createExperimentPlan, executeExperiment, experimentReport, saveExperimentPlan } from "./experiment";
import { planMethods, type ApplicationFeature } from "./method-planner";
import { inspectCoverage } from "./coverage";
import { inventoryApi } from "./api-inventory";
import { evaluateExperiments } from "./evaluation";
import { checkSessions } from "./session-runner";
import { doctor, runVerification } from "./verification";
import { runOfflineSmoke } from "./offline-smoke";
import { importCorpus } from "./corpus-import";
import { H1Store } from "./h1-store";
import { collectH1Reports, planH1Collection } from "./h1-collector";
import { prepareH1Bulk, executeH1Bulk } from "./h1-bulk";
import { importH1MirrorBatch } from "./h1-mirror-import";
import { importH1MarkdownBatch, importH1ConvertedBatch, H1MarkdownStore } from "./h1-markdown";
import { searchH1References } from "./h1-runtime";
import { prepareH1Ingest, executeH1Ingest } from "./h1-ingest";
import { checkH1Staging, recordH1StagingReview, writeH1StagingSchemas } from "./h1-staging";
import { exportVerifiedSARIF } from "./sarif";
import { admitReviewedH1Bundle } from "./h1-reviewed-bundle";
import { previewReviewedH1 } from "./h1-reviewed-preview";
import { importH1ApiGeneration } from "./h1-api-import";
import { exportH1StagingCompatibility } from "./h1-staging-bridge";
import { options, required } from "./cli-options";
import { attackPacks } from "./attack-packs";

const HELP = `devox — controlled security research harness (built on OMP SDK 18.12.6, MIT)

bun run cli --help
bun run cli chat [--config <private-chat.json>] [--workspace <path>] [--session <id> | --continue true]
bun run cli chat-login [--config <private-chat.json>]
bun run cli chat-auth-status [--config <private-chat.json>]
bun run cli chat-auth-refresh [--config <private-chat.json>]
bun run cli chat-logout [--config <private-chat.json>]
bun run cli chat-grant-status [--config <private-chat.json>]
bun run cli chat-grant-approve [--config <proposed-private-chat.json>] --expected-old <sha256> --proposed-new <sha256> [--output-review <current-review-sha256>]
bun run cli workbench-doctor [--config <private-chat.json>] [--data-config <run.json>] [--probe-worker true] [--verify-data true] [--control-path <private-socket>]
bun run cli inspect --config <project-relative.json>
bun run cli validate --config <project-relative.json>
bun run cli run --config <project-relative.json>
bun run cli resume --run <run_id> [--config <unchanged.json>]
bun run cli report --run <run_id>
bun run cli coverage --run <run_id>
bun run cli engagement-report --run <run_id>
bun run cli attack-packs
bun run cli api-inventory --config <project-relative.json> [--spec <openapi.json>] [--runs <run_ids>]
bun run cli evaluate --manifest <evaluation-only.json> --experiments <experiment_ids>
bun run cli session-plan --config <project-relative.json>
bun run cli session-check --config <project-relative.json> [--actors <actor_ids>]
bun run cli doctor [--config <project-relative.json>]
bun run cli verify [--mode offline|full]
bun run cli smoke-offline [--profiles baseline,rag,skill-rag] [--skills <ids>] [--skill-verification human|reviewed]
bun run cli corpus-plan --manifest <licensed-local-corpus.json>
bun run cli corpus-import --manifest <licensed-local-corpus.json>
bun run cli h1-plan --index <public-index.csv> [--offset <n>] [--limit <1..32>]
bun run cli h1-collect --index <public-index.csv> [--offset <n>] [--limit <1..32>] [--directory <cache>] [--retry-unavailable true]
bun run cli h1-bulk-plan --index <public-index.csv> [--directory <cache>] [--queues <queue-directory>]
bun run cli h1-bulk [--queue <h1bulk_id>] [--queues <queue-directory>] [--batches <n>] [--retry-unavailable true]
bun run cli h1-import-mirror --batch <JSONL> --manifest <pinned-tree.json> [--directory <cache>] [--body-access private-reference]
bun run cli h1-import-markdown --batch <JSONL> --manifest <pinned-tree.json> [--directory <markdown-cache>]
bun run cli h1-import-converted --batch <JSONL> --manifest <pinned-tree.json> [--directory <converted-cache>]
bun run cli h1-cache-plan [--snapshot <latest-pointer.json>] [--cache <cache>] [--plans <ingest-directory>]
bun run cli h1-cache-import [--ingest <h1ingest_id>] [--plans <ingest-directory>] [--batches <n>] [--body-access metadata-only|private-reference]
bun run cli h1-api-import --manifest <api-manifest.json> --sha256 <manifest-sha256> [--cache <isolated-api-cache>] [--ids <comma-separated-ids>] [--limit <n>] [--apply true]
bun run cli staging-schema [--directory <schema-output>]
bun run cli staging-check [--directory <semantic-bundle>] [--raw-snapshot <raw-pointer.json>]
bun run cli staging-export --directory <producer-bundle> --generation-sha256 <run-json-sha256> --output <new-private-export>
bun run cli staging-review --validation <result.json> --reviewer <id> --decision approve|reject --note <text>
bun run cli staging-admit --review <review.json> --validation <result.json> [--methods <mth-id,...>] [--exclusions <h1-admission-exclusions.json>] [--directory <expected-immutable-directory>]
bun run cli h1-reviewed-preview --config <run.json> (--query <text> | --report <id> | --method <mth-id>) [--limit <1..5>] [--focus overview|reproduction|impact|conditions] [--cursor <cursor>] [--max-bytes <n>]
bun run cli export-sarif --run <run_id> [--directory <per-run-export-child>]
bun run cli h1-search --query <text> [--directory <cache>] [--ids <comma-separated-ids>]
bun run cli h1-read --report <id> --section <section-id> [--directory <cache>] [--focus reproduction|impact|conditions|overview] [--cursor <cursor>] [--body-access private-reference]
bun run cli lab [--mode vulnerable|fixed|public|all] [--profile baseline|rag|skill-rag]
bun run cli knowledge --query <text> [--config <project-relative.json>]
bun run cli method-plan --config <project-relative.json> --features <comma-separated-features> [--technologies <hints>] [--limit <1..12>]
bun run cli pilot
bun run cli pilot-artifacts
bun run cli pilot-publish --digest <approved-release-sha256> --reviewer <recorded-reviewer>
bun run cli smoke [--profiles baseline,rag,skill-rag] [--skills <ids>] [--skill-verification human|reviewed]
bun run cli compare-plan --config <project-relative.json> [--repetitions <1..30>]
bun run cli compare --config <project-relative.json> [--repetitions <1..30>]
bun run cli experiment-report --experiment <experiment_id>

run uses an explicitly configured OpenAI-compatible model; validate/lab use
operator-authored recipes and are NOT model discovery benchmarks.
Research has no shell or generic scanner. An explicitly enabled browser uses the contained broker-backed navigate-and-snapshot adapter.
Model and actor secrets use dedicated HARNESS_MODEL_*/HARNESS_ACTOR_* env refs.
Official API import is local and dry-run by default; --apply true is required for writes.
Staging export preserves producer data and never reviews, admits or activates it.
`;
export async function main(args: string[]): Promise<void> {
  const [command = "--help", ...rest] = args;
  if (["--help", "help", "-h"].includes(command)) { console.log(HELP); return; }
  if (command === "doctor") {
    const opts = options(rest, ["--config"]); const result = doctor(opts["--config"] ? loadConfig(opts["--config"]) : undefined);
    console.log(JSON.stringify(result, null, 2)); if (!result.readyForConfiguredRun) process.exitCode = 2;
  } else if (command === "verify") {
    const opts = options(rest, ["--mode"]), mode = opts["--mode"] ?? "offline";
    if (!["offline", "full"].includes(mode)) throw new Error("Unknown verification mode");
    const result = await runVerification(mode as "offline" | "full"); console.log(JSON.stringify(result, null, 2));
    if (result.status !== "passed") process.exitCode = result.status === "environment-blocked" ? 3 : 2;
  } else if (command === "inspect") {
    const opts = options(rest, ["--config"]);
    console.log(JSON.stringify(publicConfig(loadConfig(required(opts, "--config"))), null, 2));
  } else if (command === "run" || command === "validate") {
    const opts = options(rest, ["--config"]);
    const config = loadConfig(required(opts, "--config"));
    const summary = await (command === "run" ? executeResearch(config) : executeValidation(config));
    console.log(JSON.stringify(summary, null, 2));
    if (summary.status !== "completed") process.exitCode = 2;
  } else if (command === "resume") {
    const opts = options(rest, ["--run", "--config"]);
    const id = required(opts, "--run");
    const dir = runDirectory(id);
    const config = opts["--config"] ? loadConfig(opts["--config"]) : parseConfig(JSON.parse(readProject(join(dir, "config.private.json"))));
    const db = new Database(inside(join(dir, "run.sqlite")), { readonly: true });
    let mode: string | undefined;
    try { mode = (db.query("SELECT value FROM meta WHERE key='mode'").get() as { value: string } | null)?.value; } finally { db.close(); }
    if (!["recipe-validation", "research"].includes(mode ?? "")) throw new Error("Unknown stored run mode");
    const summary = await (mode === "recipe-validation" ? executeValidation(config, id) : executeResearch(config, id));
    console.log(JSON.stringify(summary, null, 2));
    if (summary.status !== "completed") process.exitCode = 2;
  } else if (command === "report") {
    const opts = options(rest, ["--run"]);
    console.log(JSON.stringify(verifyRun(required(opts, "--run")), null, 2));
  } else if (command === "coverage") {
    const opts = options(rest, ["--run"]);
    console.log(JSON.stringify(inspectCoverage(required(opts, "--run")), null, 2));
  } else if (command === "engagement-report") {
    const opts = options(rest, ["--run"]), report = verifyRun(required(opts, "--run"));
    console.log(JSON.stringify({ runId: report.runId, status: report.status, engagement: report.engagement ?? null, partialIsNotNegative: true }, null, 2));
  } else if (command === "attack-packs") {
    if (rest.length) throw new Error("attack-packs takes no arguments");
    console.log(JSON.stringify({ schemaVersion: 1, attackPacks: attackPacks() }, null, 2));
  } else if (command === "api-inventory") {
    const opts = options(rest, ["--config", "--spec", "--runs"]);
    const config = loadConfig(required(opts, "--config"));
    console.log(JSON.stringify(inventoryApi(config, { specPath: opts["--spec"] ?? config.apiSpec, runIds: opts["--runs"]?.split(",") }), null, 2));
  } else if (command === "evaluate") {
    const opts = options(rest, ["--manifest", "--experiments"]);
    console.log(JSON.stringify(evaluateExperiments({ manifestPath: required(opts, "--manifest"), experimentIds: required(opts, "--experiments").split(",") }), null, 2));
  } else if (command === "session-plan") {
    const opts = options(rest, ["--config"]), config = loadConfig(required(opts, "--config"));
    console.log(JSON.stringify({ kind: "owned-session-plan", actors: (publicConfig(config).actors as Record<string, unknown>[]).filter(actor => actor.session), modelOrTargetCalls: 0 }, null, 2));
  } else if (command === "session-check") {
    const opts = options(rest, ["--config", "--actors"]);
    const result = await checkSessions(loadConfig(required(opts, "--config")), { actorIds: opts["--actors"]?.split(",") });
    console.log(JSON.stringify(result, null, 2));
    if (result.status !== "completed") process.exitCode = 2;
  } else if (command === "lab") {
    const opts = options(rest, ["--mode", "--profile"]);
    const mode = opts["--mode"] ?? "all";
    const profile = (opts["--profile"] ?? "baseline") as Profile;
    if (!["vulnerable", "fixed", "public", "all"].includes(mode) || !["baseline", "rag", "skill-rag"].includes(profile)) throw new Error("Unknown lab mode/profile");
    const results: unknown[] = [];
    for (const selected of mode === "all" ? ["vulnerable", "fixed", "public"] as LabMode[] : [mode as LabMode]) {
      const lab = startLab(selected);
      const prior = Object.fromEntries(Object.keys(lab.secrets).map(key => [key, process.env[key]]));
      Object.assign(process.env, lab.secrets);
      try {
        lab.config.profile = profile;
        const summary = await executeValidation(lab.config);
        const report = verifyRun(String(summary.runId));
        results.push({ mode: selected, status: summary.status, runId: summary.runId, cases: report.cases, accepted: (report.accepted as unknown[]).length, requests: lab.requests.length, evidenceFiles: report.evidenceFiles, experiment: "operator-recipe-validation-not-agent-discovery" });
        if (summary.status !== "completed") process.exitCode = 2;
      } finally {
        lab.stop();
        for (const [key, value] of Object.entries(prior)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
      }
    }
    const experimentId = newId("lab");
    const artifact = `harness/experiments/${experimentId}/results.json`;
    const result = { schemaVersion: 1, experimentId, kind: "operator-recipe-validation-not-agent-discovery", modelUsed: false, fixtureSha256: sha256(readProject("harness/src/lab.ts")), artifact, results };
    writeJson(artifact, result);
    console.log(JSON.stringify(result, null, 2));
  } else if (command === "knowledge") {
    const opts = options(rest, ["--query", "--config"]);
    const config = opts["--config"] ? loadConfig(opts["--config"]) : { profile: "rag" as const, knowledgeDb: inside("deliverables/vuln_knowledge_base.db"), skillIds: [] };
    const catalog = new KnowledgeCatalog(config);
    try { console.log(JSON.stringify(catalog.search(required(opts, "--query")), null, 2)); } finally { catalog.close(); }
  } else if (command === "method-plan") {
    const opts = options(rest, ["--config", "--features", "--technologies", "--limit"]);
    const result = planMethods(loadConfig(required(opts, "--config")), {
      features: required(opts, "--features").split(",") as ApplicationFeature[],
      technologies: opts["--technologies"]?.split(","), limit: opts["--limit"] === undefined ? undefined : Number(opts["--limit"]),
    });
    console.log(JSON.stringify(result, null, 2));
  } else if (command === "staging-schema") {
    const opts = options(rest, ["--directory"]);
    console.log(JSON.stringify(writeH1StagingSchemas(opts["--directory"]), null, 2));
  } else if (command === "staging-export") {
    const opts = options(rest, ["--directory", "--generation-sha256", "--output"]);
    const result = exportH1StagingCompatibility({ directory: required(opts, "--directory"),
      generationManifestSha256: required(opts, "--generation-sha256"), exportDirectory: required(opts, "--output") });
    console.log(JSON.stringify(result, null, 2));
  } else if (command === "staging-check") {
    const opts = options(rest, ["--directory", "--raw-snapshot"]);
    const result = checkH1Staging({ directory: opts["--directory"], rawSnapshotPath: opts["--raw-snapshot"] });
    console.log(JSON.stringify(result, null, 2)); if (result.status !== "valid") process.exitCode = result.status === "not-ready" ? 3 : 2;
  } else if (command === "staging-review") {
    const opts = options(rest, ["--validation", "--reviewer", "--decision", "--note"]);
    console.log(JSON.stringify(recordH1StagingReview({ validationPath: required(opts, "--validation"), reviewer: required(opts, "--reviewer"), decision: required(opts, "--decision") as "approve" | "reject", note: required(opts, "--note") }), null, 2));
  } else if (command === "export-sarif") {
    const opts = options(rest, ["--run", "--directory"]);
    console.log(JSON.stringify(exportVerifiedSARIF({ runId: required(opts, "--run"), outputDirectory: opts["--directory"] }), null, 2));
  } else if (command === "staging-admit") {
    const opts = options(rest, ["--review", "--validation", "--directory", "--methods", "--exclusions"]);
    let exclusions: { reportId: string; reason: string }[] | undefined;
    if (opts["--exclusions"] !== undefined) {
      const file: unknown = JSON.parse(readProject(opts["--exclusions"]));
      if (!file || typeof file !== "object" || !("schemaVersion" in file) || file.schemaVersion !== 1 || !("kind" in file) || file.kind !== "h1-admission-exclusions" || !("reports" in file) || !Array.isArray(file.reports)) throw new Error("--exclusions must name an h1-admission-exclusions file (schemaVersion 1, reports array)");
      exclusions = file.reports.map((entry: unknown) => {
        if (!entry || typeof entry !== "object" || !("reportId" in entry) || !("reason" in entry) || typeof entry.reportId !== "string" || typeof entry.reason !== "string") throw new Error("--exclusions entries need string reportId and reason");
        return { reportId: entry.reportId, reason: entry.reason };
      });
    }
    console.log(JSON.stringify(admitReviewedH1Bundle({ reviewPath: required(opts, "--review"), validationPath: required(opts, "--validation"), outputDirectory: opts["--directory"], ...(opts["--methods"] === undefined ? {} : { methodIds: opts["--methods"].split(",") }), ...(exclusions ? { exclusions } : {}) }), null, 2));
  } else if (command === "h1-reviewed-preview") {
    const opts = options(rest, ["--config", "--query", "--report", "--method", "--limit", "--focus", "--cursor", "--max-bytes"]);
    console.log(JSON.stringify(previewReviewedH1({ config: loadConfig(required(opts, "--config")), query: opts["--query"], reportId: opts["--report"], methodId: opts["--method"], limit: opts["--limit"] === undefined ? undefined : Number(opts["--limit"]), focus: opts["--focus"] as "overview" | "reproduction" | "impact" | "conditions" | undefined, cursor: opts["--cursor"], maxBytes: opts["--max-bytes"] === undefined ? undefined : Number(opts["--max-bytes"]) })));
  } else if (command === "h1-plan" || command === "h1-collect") {
    const opts = options(rest, ["--index", "--ids", "--offset", "--limit", "--directory", "--retry-unavailable", "--refresh"]);
    const flag = (name: string): boolean => { if (opts[name] !== undefined && !["true", "false"].includes(opts[name])) throw new Error(`Invalid boolean ${name}`); return opts[name] === "true"; };
    const input = { indexCsvPath: opts["--index"], reportIds: opts["--ids"]?.split(","), offset: opts["--offset"] === undefined ? undefined : Number(opts["--offset"]), limit: opts["--limit"] === undefined ? undefined : Number(opts["--limit"]), cacheDir: opts["--directory"] ?? "research/corpus/hackerone", retryUnavailable: flag("--retry-unavailable"), refresh: flag("--refresh") };
    const result = command === "h1-plan" ? planH1Collection(input) : await collectH1Reports(input);
    console.log(JSON.stringify(result, null, 2)); if (command === "h1-collect" && "stopReason" in result && result.stopReason) process.exitCode = 3;
  } else if (command === "h1-bulk-plan") {
    const opts = options(rest, ["--index", "--directory", "--queues"]);
    console.log(JSON.stringify(prepareH1Bulk({ indexCsvPath: required(opts, "--index"), cacheDir: opts["--directory"] ?? "research/corpus/hackerone", directory: opts["--queues"] }), null, 2));
  } else if (command === "h1-bulk") {
    const opts = options(rest, ["--queue", "--queues", "--batches", "--retry-unavailable"]);
    if (opts["--retry-unavailable"] !== undefined && !["true", "false"].includes(opts["--retry-unavailable"])) throw new Error("Invalid retry flag");
    const result = await executeH1Bulk({ queueId: opts["--queue"], directory: opts["--queues"], maxBatches: opts["--batches"] === undefined ? undefined : Number(opts["--batches"]), retryUnavailable: opts["--retry-unavailable"] === "true" });
    console.log(JSON.stringify(result, null, 2)); if (result.status === "blocked") process.exitCode = 3;
  } else if (command === "h1-import-mirror") {
    const opts = options(rest, ["--batch", "--manifest", "--directory", "--body-access"]);
    const source = JSON.parse(readProject(required(opts, "--manifest")));
    console.log(JSON.stringify(importH1MirrorBatch({ batchPath: required(opts, "--batch"), manifestPath: required(opts, "--manifest"), cacheDir: opts["--directory"] ?? "research/corpus/hackerone", repository: source.repository, commit: source.commit, treeSha: source.treeSha, bodyAccess: opts["--body-access"] as "metadata-only" | "private-reference" | undefined }), null, 2));
  } else if (command === "h1-import-markdown" || command === "h1-import-converted") {
    const opts = options(rest, ["--batch", "--manifest", "--directory"]);
    const importer = command === "h1-import-markdown" ? importH1MarkdownBatch : importH1ConvertedBatch;
    console.log(JSON.stringify(importer({ batchPath: required(opts, "--batch"), manifestPath: required(opts, "--manifest"), directory: opts["--directory"] }), null, 2));
  } else if (command === "h1-cache-plan") {
    const opts = options(rest, ["--snapshot", "--cache", "--plans"]);
    console.log(JSON.stringify(prepareH1Ingest({ snapshotPath: opts["--snapshot"], cacheDir: opts["--cache"], directory: opts["--plans"] }), null, 2));
  } else if (command === "h1-api-import") {
    const opts = options(rest, ["--manifest", "--sha256", "--cache", "--ids", "--limit", "--apply"]);
    if (opts["--apply"] !== undefined && !["true", "false"].includes(opts["--apply"])) throw new Error("--apply must be true or false");
    console.log(JSON.stringify(importH1ApiGeneration({ manifestPath: required(opts, "--manifest"),
      expectedManifestSha256: required(opts, "--sha256"), cacheDir: opts["--cache"], apply: opts["--apply"] === "true",
      reportIds: opts["--ids"] === undefined ? undefined : opts["--ids"].split(","),
      maxReports: opts["--limit"] === undefined ? undefined : Number(opts["--limit"]) }), null, 2));
  } else if (command === "h1-cache-import") {
    const opts = options(rest, ["--ingest", "--plans", "--batches", "--body-access"]);
    const result = executeH1Ingest({ ingestId: opts["--ingest"], directory: opts["--plans"], maxBatches: opts["--batches"] === undefined ? undefined : Number(opts["--batches"]), bodyAccess: opts["--body-access"] as "metadata-only" | "private-reference" | undefined });
    console.log(JSON.stringify(result, null, 2)); if (result.status === "error") process.exitCode = 2;
  } else if (command === "h1-search") {
    const opts = options(rest, ["--query", "--directory", "--ids"]);
    console.log(JSON.stringify(searchH1References(opts["--directory"] ?? "research/corpus/hackerone", { query: required(opts, "--query"), reportIds: opts["--ids"]?.split(",") }), null, 2));
  } else if (command === "h1-read") {
    const opts = options(rest, ["--report", "--section", "--directory", "--body-access", "--focus", "--cursor"]);
    const directory = opts["--directory"] ?? "research/corpus/hackerone", primary = new H1Store({ directory, bodyAccess: opts["--body-access"] as "metadata-only" | "private-reference" | undefined });
    const request = { reportId: required(opts, "--report"), section: required(opts, "--section"), focus: opts["--focus"] as import("./h1-store").H1ReadFocus | undefined, cursor: opts["--cursor"] };
    const result = ["mirror_markdown_0", "mirror_text_0"].includes(request.section) ? primary.latest(request.reportId) ? { status: "unavailable", reason: "primary-version-present-no-converted-fallback", text: "" } : new H1MarkdownStore({ directory: join(directory, "markdown-references"), bodyAccess: opts["--body-access"] as "metadata-only" | "private-reference" | undefined }).read(request) : primary.read(request);
    console.log(JSON.stringify(result, null, 2));
  } else if (command === "corpus-plan" || command === "corpus-import") {
    const opts = options(rest, ["--manifest"]);
    console.log(JSON.stringify(await importCorpus(required(opts, "--manifest"), { dryRun: command === "corpus-plan" }), null, 2));
  } else if (command === "pilot") {
    options(rest, []);
    console.log(JSON.stringify(await runKnowledgePilot(), null, 2));
  } else if (command === "pilot-artifacts") {
    options(rest, []);
    console.log(JSON.stringify(writePilotArtifacts(inside("research/corpus/harness-pilot/artifacts"), loadPilotCorpus()), null, 2));
  } else if (command === "pilot-publish") {
    const opts = options(rest, ["--digest", "--reviewer"]);
    const result = await publishPilotSkills(required(opts, "--digest"), required(opts, "--reviewer"));
    console.log(JSON.stringify(result, null, 2));
    if (result.status !== "published") process.exitCode = 2;
  } else if (command === "smoke" || command === "smoke-offline") {
    const opts = options(rest, ["--profiles", "--skills", "--skill-verification"]);
    const profiles = (opts["--profiles"] ?? "baseline").split(",") as Profile[];
    if (!profiles.length || profiles.some(profile => !["baseline", "rag", "skill-rag"].includes(profile))) throw new Error("Unknown smoke profile");
    const tier = opts["--skill-verification"] ?? "human";
    if (!["human", "reviewed"].includes(tier)) throw new Error("Unknown skill verification tier");
    console.log(JSON.stringify(await (command === "smoke" ? runSmoke : runOfflineSmoke)(profiles, opts["--skills"]?.split(",") ?? [], tier as "human" | "reviewed"), null, 2));
  } else if (command === "compare" || command === "compare-plan") {
    const opts = options(rest, ["--config", "--repetitions"]);
    const plan = createExperimentPlan(loadConfig(required(opts, "--config")), opts["--repetitions"] === undefined ? 1 : Number(opts["--repetitions"]));
    if (command === "compare-plan") {
      saveExperimentPlan(plan);
      console.log(JSON.stringify({ ...plan, config: publicConfig(plan.config), artifact: `harness/experiments/${plan.experimentId}/plan.json`, modelOrTargetCalls: 0 }, null, 2));
    } else {
      const result = await executeExperiment(plan);
      console.log(JSON.stringify(result, null, 2));
      if (result.status !== "completed") process.exitCode = 2;
    }
  } else if (command === "experiment-report") {
    const opts = options(rest, ["--experiment"]);
    const result = experimentReport(required(opts, "--experiment"));
    console.log(JSON.stringify(result, null, 2));
    if (result.status !== "completed") process.exitCode = 2;
  } else throw new Error(`Unknown command: ${command}`);
}
