import { afterEach, expect, spyOn, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { parseConfig } from "../src/config";
import { executeResearch } from "../src/controller";
import { createExperimentPlan, executeExperiment, experimentDirectory, profileConfig } from "../src/experiment";
import { normalizeH1Report } from "../src/h1-format";
import { privateH1MethodEnvironment } from "../src/h1-private-environment";
import { H1Store } from "../src/h1-store";
import { KnowledgeCatalog } from "../src/knowledge";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { inside, isolateProcess, newId, readProject, sha256, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import type { Profile, RunConfig } from "../src/types";
import type { performModelHttpAttempt } from "../src/model-gateway";
import { createReviewedFixture, sealReviewedRecord } from "./helpers/h1-reviewed-fixture";

// Synthetic approved records and injected physical transports only. Actual SDK,
// experiment, controller, broker, ledger and portable evidence checks remain real.
const fixtures: ReturnType<typeof createReviewedFixture>[] = [], runPaths = new Set<string>(), experimentIds = new Set<string>(), programIds = new Set<string>();
const spies: { mockRestore(): void }[] = [];
afterEach(() => {
  for (const spy of spies.splice(0)) spy.mockRestore();
  for (const path of runPaths) rmSync(path, { recursive: true, force: true }); runPaths.clear();
  for (const id of experimentIds) rmSync(experimentDirectory(id), { recursive: true, force: true }); experimentIds.clear();
  for (const fixture of fixtures.splice(0)) fixture.cleanup();
  if (programIds.size && existsSync(join(STATE, "traffic.sqlite"))) {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { db.exec("PRAGMA busy_timeout=5000"); for (const id of programIds) { db.query("DELETE FROM dispatches WHERE program=?").run(id); db.query("DELETE FROM policies WHERE program=?").run(id); } } finally { db.close(); }
  }
  programIds.clear();
});
function denySharedKnowledge() {
  const open = spyOn(KnowledgeCatalog.prototype as any, "open").mockImplementation(() => { throw new Error("Shared database must never open for exclusive private methods"); });
  const search = spyOn(KnowledgeCatalog.prototype, "search").mockImplementation(() => { throw new Error("Shared knowledge search must stay disabled"); });
  const skills = spyOn(KnowledgeCatalog.prototype, "skillContext").mockImplementation(() => { throw new Error("Shared skill loading must stay disabled"); });
  spies.push(open, search, skills); return { open, search, skills };
}
function setup(options: { admitted?: boolean; twoReports?: boolean; reportIds?: string[] | "all-local" } = {}) {
  isolateProcess();
  const f = createReviewedFixture(); fixtures.push(f);
  if (options.twoReports) {
    const card = sealReviewedRecord({ ...structuredClone(f.card), reportId: "222", sourceIds: [f.sources[1].sourceId], evidence: [{ key: "e1", fragmentId: f.fragments[1].fragmentId }] });
    f.reportCards.push(card); f.searchCards.push(sealReviewedRecord({ ...structuredClone(f.search), reportId: "222", reportCardId: card.cardId, fragmentIds: [f.fragments[1].fragmentId] }));
    f.inventories[1].processingStatus = "processed"; f.inventories[1].reason = null;
    f.method.sourceReportIds = ["111", "222"]; f.method.supportLevel = "multiple-reports"; f.method.evidence.push({ key: "e2", reportId: "222", fragmentId: f.fragments[1].fragmentId }); f.persist();
  }
  const pin = f.admit(options.admitted === false ? undefined : [f.method.methodId]), offline = createOfflineSystemFixture("fixed");
  const { labReset: _reset, targetState: _state, model: _model, ...base } = offline.config;
  const archive = new H1Store({ directory: join(f.root, "cache"), bodyAccess: "private-reference" });
  const config = parseConfig({ ...base, profile: "baseline", objective: "Synthetic private-method comparison; not live inference or discovery evidence",
    targets: [{ id: "api", origin: "http://127.0.0.1:9", pathPrefixes: ["/meta"], methods: ["GET", "HEAD"], allowLocal: true }], actors: [], cases: [],
    knowledgeDb: join(f.root, "shared-db-must-not-exist.db"), skillIds: [], maxRequests: 16,
    model: { id: "scripted-private-method-comparison", baseUrl: "http://127.0.0.1:9/v1", maxRequests: 8, maxOutputTokens: 1024, maxTotalTokens: 250000, timeoutSeconds: 5, pricing: { inputPerMillion: 0, outputPerMillion: 0 } },
    hackerone: { directory: archive.directory, exclusive: true, bodyAccess: "private-reference", reportIds: options.reportIds ?? "all-local", reviewedBundle: pin, methodIds: [f.method.methodId] } });
  programIds.add(config.programId);
  const save = (kind: "same" | "private" | "changed") => {
    const body = kind === "same" ? f.raws.get(f.sources[0].sourceId)!.toString("utf8") : JSON.stringify({ id: "111", public: kind !== "private", title: "New synthetic source observation", vulnerability_information: "CHANGED_SOURCE_BYTES" });
    archive.recordFetch({ reportId: "111", raw: body, normalized: normalizeH1Report("111", { body, fetch: { url: "https://hackerone.com/reports/111.json", checkedAt: new Date().toISOString(), statusCode: 200, transport: "synthetic-test" } }) });
  };
  const plan = (repetitions = 1) => { const value = createExperimentPlan(config, repetitions); experimentIds.add(value.experimentId); return value; };
  return { f, config, pin, archive, save, plan };
}

test("exclusive private methods plan all three arms, rotate order and bind source/method digests without opening shared SQL", () => {
  const { config, plan } = setup(), blocked = denySharedKnowledge(), p = plan(3), methodEnvironment = privateH1MethodEnvironment(config.hackerone!);
  expect(p.trials.map(trial => trial.profile)).toEqual(["baseline", "rag", "skill-rag", "rag", "skill-rag", "baseline", "skill-rag", "baseline", "rag"]);
  expect(p.environment.skillContextBasis).toBe("private-selected-methods-lazy-reference"); expect(p.environment.skillContextDigest).toBe(methodEnvironment.methodContextDigest);
  expect(p.environment.hackeroneDigest).toBe(methodEnvironment.referenceFingerprint); expect(p.environment.knowledgeDigest).toMatch(/^[a-f0-9]{64}$/); expect(methodEnvironment.methodCount).toBe(1);
  for (const profile of ["baseline", "rag", "skill-rag"] as const) {
    const arm = profileConfig(config, profile); expect(arm.profile).toBe(profile); expect(arm.skillIds).toEqual([]); expect(arm.hackerone?.methodIds).toEqual(config.hackerone?.methodIds);
    expect(arm.model).toEqual(config.model); expect(arm.targets).toEqual(config.targets); expect(arm.rate).toEqual(config.rate);
  }
  expect(p.targetState).toBe("not-reset-or-equivalence-verified"); expect(p.limits.trials).toBe(9); expect(existsSync(config.knowledgeDb)).toBe(false);
  expect(blocked.open).not.toHaveBeenCalled(); expect(blocked.search).not.toHaveBeenCalled(); expect(blocked.skills).not.toHaveBeenCalled();
});

test("comparison rejects unknown or unadmitted private methods and missing whole-report source scope before execution", () => {
  const unadmitted = setup({ admitted: false }); expect(() => unadmitted.plan()).toThrow("has not been admitted");
  const unknown = setup(); expect(() => createExperimentPlan({ ...unknown.config, hackerone: { ...unknown.config.hackerone!, methodIds: ["mth_" + "0".repeat(16)] } })).toThrow("has not been admitted");
  const outside = setup({ twoReports: true, reportIds: ["111"] }); expect(() => outside.plan()).toThrow("source scope or current revision");
  expect(existsSync(unadmitted.config.knowledgeDb)).toBe(false); expect(existsSync(unknown.config.knowledgeDb)).toBe(false); expect(existsSync(outside.config.knowledgeDb)).toBe(false);
});

test("exclusive method comparisons require explicit methods and private access but do not enable shared skills", () => {
  const { config } = setup();
  expect(() => createExperimentPlan({ ...config, hackerone: { ...config.hackerone!, methodIds: undefined } })).toThrow("explicitly selected admitted private methods");
  expect(() => createExperimentPlan({ ...config, hackerone: { ...config.hackerone!, bodyAccess: "metadata-only" } })).toThrow("explicit private-reference");
  expect(() => profileConfig({ ...config, skillIds: ["SHARED-METHOD"] }, "skill-rag")).toThrow("no shared skillIds");
});

test("mixed comparisons validate unknown and unadmitted private selections before opening shared knowledge", () => {
  const blocked = denySharedKnowledge();
  for (const admitted of [false, true]) {
    const f = setup({ admitted }), mixed = { ...f.config, skillIds: ["SHARED-SYNTHETIC"], hackerone: { ...f.config.hackerone!, exclusive: false,
      ...(admitted ? { methodIds: ["mth_" + "0".repeat(16)] } : {}) } };
    expect(() => createExperimentPlan(mixed)).toThrow("has not been admitted"); expect(existsSync(mixed.knowledgeDb)).toBe(false);
  }
  expect(blocked.open).not.toHaveBeenCalled(); expect(blocked.search).not.toHaveBeenCalled(); expect(blocked.skills).not.toHaveBeenCalled();
});

test("valid mixed comparison binds shared prefill and private lazy-method digests separately", () => {
  const f = setup(), database = join(f.f.root, "synthetic-shared.db"), db = new Database(database, { create: true });
  try {
    db.exec(readProject("deliverables/schema.sql"));
    db.query("INSERT INTO sources(source_id,name,main_url,source_type,content_class,access,verification_status,is_rag_eligible,license) VALUES(?,?,?,?,?,?,?,?,?)")
      .run("SRC-PRIVATE-TEST", "Synthetic shared method", "https://fixture.invalid", "methodology", "methodology_guide", "open", "verified", 1, "MIT");
    db.query("INSERT INTO catalog_items(item_id,source_id,title,url,is_eval_holdout) VALUES(?,?,?,?,0)").run("ITEM-PRIVATE-TEST", "SRC-PRIVATE-TEST", "Synthetic authorization", "https://fixture.invalid/shared");
    // Synthetic flags exercise the existing human-tier loader; they are not a
    // declaration of actual human review of the separate private H1 method.
    db.query("INSERT INTO knowledge_extractions(extraction_id,item_id,source_id,vuln_class,root_cause,preconditions,discovery_method,verification_proof,false_positive_conditions,verified_by_human) VALUES(?,?,?,?,?,?,?,?,?,1)")
      .run("EXT-PRIVATE-TEST", "ITEM-PRIVATE-TEST", "SRC-PRIVATE-TEST", "Authorization", "Synthetic shared root", "Synthetic owned accounts", "Synthetic shared check", "Synthetic witness", "Synthetic public control");
    db.query("INSERT INTO omp_skills(skill_id,skill_slug,title,vuln_class,applicability_preconditions,discovery_and_test_steps_md,verification_evidence_spec,false_positive_guards,version_and_filter_constraints,supporting_extraction_ids_json,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
      .run("SHARED-SYNTHETIC", "shared-synthetic-method", "Synthetic shared skill", "Authorization", "Synthetic owned pair", "Synthetic shared steps", "Synthetic witness", "Synthetic public control", "Synthetic fixture only", '["EXT-PRIVATE-TEST"]', "reviewed");
    db.query("INSERT INTO sources_fts(source_id,name) VALUES(?,?)").run("SRC-PRIVATE-TEST", "Synthetic shared authorization");
    db.query("INSERT INTO catalog_items_fts(item_id,source_id,title,url) VALUES(?,?,?,?)").run("ITEM-PRIVATE-TEST", "SRC-PRIVATE-TEST", "Synthetic authorization", "https://fixture.invalid/shared");
    db.query("INSERT INTO extractions_fts(extraction_id,vuln_class,root_cause) VALUES(?,?,?)").run("EXT-PRIVATE-TEST", "Authorization", "Synthetic shared root");
  } finally { db.close(); }
  const config = parseConfig({ ...f.config, knowledgeDb: database, skillIds: ["SHARED-SYNTHETIC"], hackerone: { ...f.config.hackerone!, exclusive: false } }), plan = createExperimentPlan(config); experimentIds.add(plan.experimentId);
  const privateContext = privateH1MethodEnvironment(config.hackerone!), catalog = new KnowledgeCatalog(profileConfig(config, "skill-rag"));
  let shared: string; try { shared = catalog.skillContext(); } finally { catalog.close(); }
  expect(plan.environment.skillContextBasis).toBe("shared-reviewed-prefill-and-private-selected-methods"); expect(plan.environment.skillContextDigest).toBe(sha256(shared));
  expect(plan.environment.privateMethodContextDigest).toBe(privateContext.methodContextDigest); expect(plan.environment.hackeroneDigest).toBe(privateContext.referenceFingerprint);
  expect(shared).toContain("Synthetic shared skill"); expect(shared).not.toContain(f.f.method.title); expect(plan.trials).toHaveLength(3);
});

test("a current primary private or changed source blocks preflight before any experiment driver callback", async () => {
  for (const kind of ["private", "changed"] as const) {
    const f = setup(), p = f.plan(); f.save(kind);
    expect(() => f.plan()).toThrow("source scope or current revision"); let callbacks = 0;
    const report = await executeExperiment(p, async () => { callbacks++; throw new Error("Driver must not start after source denial/revision"); }) as any;
    expect(callbacks).toBe(0); expect(report.state).toBe("stopped"); expect(report.trials.map((trial: any) => trial.state)).toEqual(["error", "pending", "pending"]);
    expect(report.executionSource).toBe("injected-host-test-driver"); expect(existsSync(f.config.knowledgeDb)).toBe(false);
  }
});

function scriptedModel(profile: Profile, methodId: string, seen: string[], counts: Record<Profile, number>): typeof performModelHttpAttempt {
  let step = 0;
  return async (body, options) => {
    if (options.signal?.aborted) throw new Error("Synthetic model dispatch was already aborted");
    counts[profile]++; seen.push(body); const input = JSON.parse(body), tools = input.tools.map((tool: any) => tool.function.name).sort();
    expect(tools).toEqual(["propose_finding", "target_request", ...(profile === "baseline" ? [] : ["read_hackerone_report", "search_hackerone_reports"])].sort());
    const sequence = [
      { name: "target_request", args: { target: "api", actor: "anonymous", path: "/meta", method: "GET" } },
      ...(profile === "baseline" ? [] : [{ name: "search_hackerone_reports", args: { query: "111", limit: 1 } },
        { name: "read_hackerone_report", args: { reportId: "111", section: profile === "skill-rag" ? `private_method_${methodId}` : "reviewed_report_0", focus: "overview", maxBytes: 3072 } }]),
    ];
    const call = sequence[step++], delta = call ? { role: "assistant", tool_calls: [{ index: 0, id: `private_fixture_${profile}_${step}`, type: "function", function: { name: call.name, arguments: JSON.stringify(call.args) } }] } : { role: "assistant", content: "Synthetic protocol fixture complete; no live discovery claim." };
    const frame = { id: `private_chat_${profile}_${step}`, object: "chat.completion.chunk", created: 1, model: input.model, choices: [{ index: 0, delta, finish_reason: null }] };
    const end = { ...frame, choices: [{ index: 0, delta: {}, finish_reason: call ? "tool_calls" : "stop" }], usage: { prompt_tokens: 100, completion_tokens: 40, total_tokens: 140 } };
    const raw = Buffer.from(`data: ${JSON.stringify(frame)}\n\ndata: ${JSON.stringify(end)}\n\ndata: [DONE]\n\n`);
    return { status: 200, headers: { "content-type": "text/event-stream" }, body: raw, bytes: raw.length, requestId: `private-scripted-${profile}-${step}` };
  };
}

test("actual SDK three-arm comparison uses target→card→private method only in Skill+RAG with synthetic execution tags", async () => {
  const f = setup(), blocked = denySharedKnowledge(), p = f.plan(), observed: Record<Profile, string[]> = { baseline: [], rag: [], "skill-rag": [] }, modelCounts: Record<Profile, number> = { baseline: 0, rag: 0, "skill-rag": 0 };
  let targetCallbacks = 0;
  const report = await executeExperiment(p, async (arm, resumeId, context) => executeResearch(arm, resumeId, { ...context,
    onRunStarted: id => { runPaths.add(inside(`harness/runs/${id}`)); context?.onRunStarted?.(id); },
    brokerFactory: (config, store) => new HttpBroker(config, store, { transport: async (url, addresses, method) => {
      targetCallbacks++; expect(url.href).toBe("http://127.0.0.1:9/meta"); expect(addresses).toEqual([{ address: "127.0.0.1", family: 4 }]); expect(method).toBe("GET");
      return { status: 200, headers: { "content-type": "application/json" }, rawHeaders: ["Content-Type", "application/json"], body: Buffer.from('{"fixture":"private-comparison"}') };
    } }), modelTransport: scriptedModel(arm.profile, f.f.method.methodId, observed[arm.profile], modelCounts),
  })) as any;
  expect(report.status).toBe("completed"); expect(report.state).toBe("finished"); expect(report.executionSource).toBe("injected-host-test-driver");
  expect(report.trials.every((trial: any) => trial.usableForComparison && trial.sealedExecutionSource === "injected-host-test-driver")).toBe(true);
  expect(modelCounts).toEqual({ baseline: 2, rag: 4, "skill-rag": 4 }); expect(targetCallbacks).toBe(3);
  for (const trial of report.trials) {
    const run = verifyRun(trial.runId) as any; expect(run.eventSealVerified).toBe(true); expect(run.recordsSealVerified).toBe(true);
    expect(run.hostExecutionOverrides).toBe("injected-host-test"); expect(run.modelTransportSource).toBe("host-injected-protocol-fixture"); expect(run.targetTransportSource).toBe("injected-host-test"); expect(run.accepted).toHaveLength(0);
    if (trial.profile === "baseline") expect(run.h1ReferenceEvidence).toBeUndefined();
    else { expect(run.h1ReferenceEvidence.protocolVersion).toBe(3); expect(run.h1ReferenceEvidence.reviewedAvailableReadsVerified).toBe(trial.profile === "rag" ? 1 : 0); expect(run.h1ReferenceEvidence.methodAvailableReadsVerified).toBe(trial.profile === "skill-rag" ? 1 : 0); }
  }
  expect(observed.baseline.join("\n")).not.toContain("Synthetic candidate"); expect(observed.rag.join("\n")).not.toContain("Synthetic candidate"); expect(observed["skill-rag"].join("\n")).toContain("Synthetic candidate");
  expect(existsSync(f.config.knowledgeDb)).toBe(false); expect(blocked.open).not.toHaveBeenCalled(); expect(blocked.search).not.toHaveBeenCalled(); expect(blocked.skills).not.toHaveBeenCalled();
  expect(report.scientificClaim).toContain("no ground-truth");
});
