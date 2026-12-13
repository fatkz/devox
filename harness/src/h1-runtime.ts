import { H1Store, type H1SearchInput } from "./h1-store";
import { H1MarkdownStore } from "./h1-markdown";
import { join } from "node:path";
import { existsSync } from "node:fs";
import type { H1Config } from "./h1-config";
import { h1ReportId } from "./h1-format";
import { inside, readProject, sha256, writeExclusive } from "./paths";
import { canonical } from "./skill-review";
import type { Receipt } from "./types";
import type { RunStore } from "./store";
import { ReviewedH1Reader } from "./h1-reviewed-reader";
import { H1_REVIEWED_PROOF_MAX_BYTES, assertH1PortableSnapshotBounds, decodeH1ReviewedSubset } from "./h1-reviewed-evidence";
import { loadReviewedH1Bundle, type VerifiedH1Bundle } from "./h1-reviewed-bundle";
import { PrivateH1MethodReader } from "./h1-private-method";
import { readH1ApiReferenceArtifacts } from "./h1-api-import";

interface BudgetState { schemaVersion: 1; fingerprint: string; searches: number; reads: number; bytes: number; delivered: Record<string, string>; selected: string[]; selectedMethods?: string[] }
interface MergedH1Cards<Reports extends unknown[]> {
  [key: string]: unknown;
  reports: Reports;
  totalMatches: number;
  totalMatchesIsUpperBound: boolean;
  truncated: boolean;
  bytes?: number;
}
export interface H1ReadInput { reportId: string; section: string; focus?: "overview" | "reproduction" | "impact" | "conditions"; cursor?: string; maxBytes?: number }
/** Local current-source policy shared by runtime and explicit operator inspection. */
export function reviewedH1SourceEligible(sourceHashes: readonly string[], archive: H1Store, markdown: H1MarkdownStore, reportId: string): boolean {
  if (!sourceHashes.length) return false;
  const current = archive.latest(reportId);
  if (current) return current.publicConfirmed && current.rawStored && ["full_description", "summary_only"].includes(current.availability) && sourceHashes.includes(current.responseSha256);
  const converted = markdown.latest(reportId);
  return !converted || sourceHashes.includes(converted.sourceSha256);
}
export function h1ReferenceFingerprint(config: H1Config): string {
  if (!config.reviewedBundle) return boundH1ReferenceFingerprint(config);
  const bundle = loadReviewedH1Bundle(config.reviewedBundle);
  return bundle.withReadOperation(() => {
    const reviewed = new ReviewedH1Reader({ ...config.reviewedBundle!, bodyAccess: config.bodyAccess, verifiedBundle: bundle });
    return boundH1ReferenceFingerprint(config, reviewed);
  });
}
/** Reuse an already validated pinned reader; disk drift is still rechecked. */
export function boundH1ReferenceFingerprint(config: H1Config, reviewed?: ReviewedH1Reader): string {
  const reviewedHash = reviewed?.fingerprint();
  if (config.reviewedBundle ? reviewedHash !== config.reviewedBundle.sha256 : reviewedHash !== undefined) throw new Error("HackerOne reviewed reader differs from the configured manifest pin");
  const ids = config.reportIds === "all-local" ? undefined : config.reportIds;
  return sha256(canonical({ json: new H1Store({ directory: config.directory }).fingerprint(ids), markdown: new H1MarkdownStore({ directory: join(config.directory, "markdown-references") }).fingerprint(ids), ...(reviewedHash ? { reviewedBundle: reviewedHash } : {}) }));
}
function mergedCards(archive: H1Store, markdown: H1MarkdownStore, input: H1SearchInput): Record<string, any> {
  const budget = input.maxBytes ?? 2048, limit = input.limit ?? 5;
  let result = archive.search(input);
  const converted = markdown.search(input);
  const allowed = converted.reports.filter((card: Record<string, any>) => !archive.latest(card.id));
  if (!allowed.length) return result;
  const primaryOnly = result;
  result = { ...result, reports: [...result.reports, ...allowed].slice(0, limit), totalMatches: result.totalMatches + converted.totalMatches,
    totalMatchesIsUpperBound: true, truncated: result.truncated || converted.truncated || result.reports.length + allowed.length > limit };
  for (;;) {
    for (let count = 0; count < 8; count++) { const bytes = Buffer.byteLength(JSON.stringify(result)); if (result.bytes === bytes) break; result.bytes = bytes; }
    if (Buffer.byteLength(JSON.stringify(result)) <= budget) return result;
    if (!result.reports.length) return primaryOnly;
    result.reports.pop(); result.truncated = true;
  }
}
/** Operator inspection shares the same compact source policy; no run/model is created. */
export function searchH1References(directory: string, input: H1SearchInput): Record<string, any> {
  return mergedCards(new H1Store({ directory }), new H1MarkdownStore({ directory: join(directory, "markdown-references") }), input);
}

/** Shared compact metadata merge for model retrieval and explicit operator preview. */
export function mergePrivateH1Cards(source: Record<string, any>, methods: Record<string, any>, input: Pick<H1SearchInput, "limit" | "maxBytes">): Record<string, any> {
  if (!methods.reports.length) return source;
  const byId = new Map<string, Record<string, any>>(methods.reports.map((card: any) => [card.id, card]));
  for (const card of source.reports) {
    const previous = byId.get(card.id);
    if (!previous) byId.set(card.id, card);
    else {
      const sections = new Map<string, any>([...previous.sections, ...card.sections].map(section => [section.id, section]));
      byId.set(card.id, { ...card, ...previous, sections: [...sections.values()], sectionCount: sections.size });
    }
  }
  const cards = [...byId.values()], limit = input.limit ?? 5, maximum = input.maxBytes ?? 2048;
  const result: MergedH1Cards<typeof cards> = { ...source, reports: cards.slice(0, limit), totalMatches: source.totalMatches + methods.totalMatches, totalMatchesIsUpperBound: true, privateMethodsConfigured: true, truncated: source.truncated || methods.truncated || cards.length > limit };
  for (;;) {
    for (let index = 0; index < 8; index++) { const bytes = Buffer.byteLength(JSON.stringify(result)); if (result.bytes === bytes) break; result.bytes = bytes; }
    if (Buffer.byteLength(JSON.stringify(result)) <= maximum) return result;
    const last = result.reports.at(-1);
    if (!last) return source;
    if (last.sections.length > 1) { last.sections.pop(); last.sectionCount = last.sections.length; } else result.reports.pop();
    result.truncated = true;
  }
}

/** A local, lazy reference reader. No source HTTP capability exists here. */
export class H1Runtime {
  private readonly archive: H1Store;
  private readonly markdown: H1MarkdownStore;
  private readonly reviewed?: ReviewedH1Reader;
  private readonly reviewedHashes?: ReadonlyMap<string, readonly string[]>;
  private readonly methods?: PrivateH1MethodReader;
  private readonly bundle?: VerifiedH1Bundle;
  private readonly fingerprint: string;
  constructor(private readonly config: H1Config, private readonly run: RunStore) {
    if (run.config.profile === "baseline") throw new Error("Baseline has no HackerOne retrieval capability");
    const version = config.methodIds?.length ? "3" : config.reviewedBundle ? "2" : "1";
    if (config.reviewedBundle && run.generation > 1 && run.get("h1_reference_evidence_version") !== version) throw new Error(`Reviewed references require protocol${version} from the original generation; start a new run`);
    this.archive = new H1Store({ directory: config.directory, bodyAccess: config.bodyAccess });
    this.markdown = new H1MarkdownStore({ directory: join(config.directory, "markdown-references"), bodyAccess: config.bodyAccess });
    const bundle = config.reviewedBundle ? loadReviewedH1Bundle(config.reviewedBundle) : undefined;
    this.bundle = bundle;
    const initialize = () => {
      if (bundle) for (const id of config.methodIds ?? []) {
        const method = bundle.methods.get(id);
        if (!method) throw new Error("Selected private H1 method has not been admitted");
        if (config.reportIds !== "all-local" && method.sourceReportIds.some(report => !config.reportIds.includes(report))) throw new Error("Private H1 method source is outside the configured report allowlist");
      }
      const reviewed = config.reviewedBundle ? new ReviewedH1Reader({ ...config.reviewedBundle, bodyAccess: config.bodyAccess, ...(bundle ? { verifiedBundle: bundle } : {}) }) : undefined;
      const methods = bundle && config.methodIds?.length && run.config.profile === "skill-rag"
        ? new PrivateH1MethodReader({ ...config.reviewedBundle!, methodIds: config.methodIds, bodyAccess: config.bodyAccess, verifiedBundle: bundle }) : undefined;
      return { reviewed, methods, hashes: reviewed?.sourceHashIndex(), fingerprint: boundH1ReferenceFingerprint(config, reviewed) };
    };
    const initialized = bundle ? bundle.withReadOperation(initialize) : initialize();
    this.reviewed = initialized.reviewed;
    this.methods = initialized.methods;
    this.reviewedHashes = initialized.hashes;
    this.fingerprint = initialized.fingerprint;
    const previous = run.get("h1_context_budget");
    if (previous && (JSON.parse(previous) as BudgetState).fingerprint !== this.fingerprint) throw new Error("HackerOne archive changed; start a new run");
    if (!previous) this.save({ schemaVersion: 1, fingerprint: this.fingerprint, searches: 0, reads: 0, bytes: 0, delivered: {}, selected: [], ...(this.methods ? { selectedMethods: [] } : {}) });
    if (run.generation === 1) {
      const previousVersion = run.get("h1_reference_evidence_version");
      if (previousVersion && previousVersion !== version) throw new Error("HackerOne evidence protocol changed during the original generation");
      if (!previousVersion) {
        run.set("h1_reference_evidence_version", version);
        run.event("h1_reference_evidence_bound", { schemaVersion: Number(version), source: version === "3" ? "portable-original-card-and-private-method-bytes" : this.reviewed ? "portable-original-and-operator-approved-derived-bytes" : "portable-original-source-bytes", findingProof: false });
      }
    }
    run.event("h1_local_reference_bound", { fingerprint: this.fingerprint, reportIds: config.reportIds, bodyAccess: config.bodyAccess,
      maxContextBytes: config.maxContextBytes, maxSearchCalls: config.maxSearchCalls, maxReadCalls: config.maxReadCalls, networkAtRuntime: false });
  }
  private state(): BudgetState { return JSON.parse(this.run.get("h1_context_budget")!) as BudgetState; }
  private selection(): string[] | undefined { return this.config.reportIds === "all-local" ? undefined : this.config.reportIds; }
  private save(state: BudgetState): void { this.run.set("h1_context_budget", JSON.stringify(state)); }
  private observedTarget(): boolean {
    return (this.run.db.query("SELECT payload FROM receipts WHERE role='researcher'").all() as { payload: string }[]).some(row => {
      const receipt = JSON.parse(row.payload) as Receipt;
      const actor = this.run.config.actors.find(actor => actor.id === receipt.request.actor);
      return receipt.actor.generation === this.run.generation && receipt.status !== null && !receipt.error && Boolean(receipt.bodyPath)
        && (receipt.actor.id === "anonymous" || Boolean(receipt.actor.identityReceiptId))
        && (!actor || new URL(receipt.url).pathname !== new URL(actor.identityPath, receipt.url).pathname);
    });
  }
  private admit(kind: "search" | "read", key: string): { state: BudgetState; remaining: number } | Record<string, unknown> {
    const state = this.state();
    if (!this.observedTarget()) return { status: "observe_target_first" };
    if (boundH1ReferenceFingerprint(this.config, this.reviewed) !== this.fingerprint) throw new Error("HackerOne archive changed during run");
    if (state.delivered[key]) return { status: "already_delivered", referenceSha256: state.delivered[key] };
    const field = kind === "search" ? "searches" : "reads", maximum = kind === "search" ? this.config.maxSearchCalls : this.config.maxReadCalls;
    if (state[field] >= maximum || state.bytes >= this.config.maxContextBytes - 256) return { status: "reference_budget_exhausted" };
    state[field]++; this.save(state); // Durable admission before reading content.
    return { state, remaining: this.config.maxContextBytes - state.bytes };
  }
  private deliver(state: BudgetState, key: string, value: unknown): unknown {
    if (boundH1ReferenceFingerprint(this.config, this.reviewed) !== this.fingerprint) throw new Error("HackerOne archive changed before reference delivery");
    const encoded = JSON.stringify(value), bytes = Buffer.byteLength(encoded);
    if (bytes > this.config.maxContextBytes - state.bytes) return { status: "reference_budget_exhausted" };
    const digest = sha256(encoded);
    state.bytes += bytes; state.delivered[key] = digest; this.save(state);
    this.run.event("h1_reference_delivered", { kind: key.startsWith("search:") ? "search" : "read", payloadSha256: digest, bytes, cumulativeBytes: state.bytes, fingerprint: this.fingerprint });
    return value;
  }
  private preserveSource(reportId: string, converted: boolean, result: Record<string, any>): void {
    if (result.status !== "available") return;
    const record = converted ? this.markdown.latest(reportId) : this.archive.latest(reportId);
    if (!record?.paths.raw) throw new Error("Retrieved reference has no immutable source member");
    const original = readProject(record.paths.raw);
    if (sha256(original) !== result.sourceSha256) throw new Error("Reference source changed before evidence preservation");
    let knownPublicIndex: boolean | null = null;
    if (!converted && "normalizedSha256" in record) {
      const normalized = readProject(record.paths.normalized);
      if (sha256(normalized) !== record.normalizedSha256) throw new Error("Reference collection metadata changed before evidence preservation");
      knownPublicIndex = JSON.parse(normalized).access?.knownPublicId === true;
    }
    const base = join(this.run.dir, "evidence", "h1-sources", reportId + "." + result.sourceSha256);
    const sourcePath = inside(base + (result.sourceBasis === "historical-converted-text" ? ".txt" : converted ? ".md" : ".json")), metadataPath = inside(base + ".provenance.json");
    if (existsSync(sourcePath)) { if (sha256(readProject(sourcePath)) !== result.sourceSha256) throw new Error("Existing reference source evidence changed"); }
    else writeExclusive(sourcePath, original);
    const api = !converted && "api" in record ? readH1ApiReferenceArtifacts(this.archive, record) : null;
    if (api) for (const member of api.members) {
      const path = inside(join(this.run.dir, member.path));
      if (existsSync(path)) {
        if (sha256(readProject(path)) !== member.sha256) throw new Error("Existing API source proof changed");
      } else writeExclusive(path, member.bytes);
    }
    const metadata = canonical({ reportId, sourceSha256: result.sourceSha256, sourceBasis: result.sourceBasis, mirror: record.mirror ?? null,
      gitBlobSha1: "gitBlobSha1" in record ? record.gitBlobSha1 : record.mirror?.gitBlobSha1 ?? null, sourceField: result.sourceField ?? null,
      publicConfirmed: "publicConfirmed" in record ? record.publicConfirmed : null,
      knownPublicIndex, collectionTransport: "transport" in record ? record.transport : "operator-file",
      archiveCheckedAt: record.checkedAt, rights: record.rights, representation: "untrusted-reference-source-not-target-finding-proof",
      ...(api ? { apiFetch: api.apiFetch } : {}) });
    if (existsSync(metadataPath)) {
      const prior = readProject(metadataPath);
      if (prior !== metadata) {
        const legacy = JSON.parse(prior), current = JSON.parse(metadata);
        const stableKeys = ["reportId", "sourceSha256", "sourceBasis", "mirror", "archiveCheckedAt", "rights", "representation", ...(api ? ["apiFetch"] : [])];
        if (["1", "2", "3"].includes(this.run.get("h1_reference_evidence_version") ?? "") || stableKeys.some(key => canonical(legacy[key]) !== canonical(current[key]))) throw new Error("Reference provenance evidence changed");
        // A legacy run's original sidecar remains immutable and keeps its weaker assurance tier.
      }
    }
    else writeExclusive(metadataPath, metadata);
  }
  private reviewedEligible(reportId: string): boolean {
    if (!this.reviewed) return false;
    const sources = this.reviewedHashes?.get(reportId) ?? [];
    return reviewedH1SourceEligible(sources, this.archive, this.markdown, reportId);
  }
  private sourceCards(input: H1SearchInput): Record<string, any> {
    const raw = mergedCards(this.archive, this.markdown, input);
    if (!this.reviewed) return raw;
    const approved = this.reviewed.search({ query: input.query ?? "", limit: input.limit, maxBytes: input.maxBytes, reportIds: this.selection(), isEligible: id => this.reviewedEligible(id) });
    if (!approved.reports.length) return raw;
    const ids = new Set(approved.reports.map((card: any) => card.id)), limit = input.limit ?? 5, maximum = input.maxBytes ?? 2048;
    const reports = [...approved.reports, ...raw.reports.filter((card: any) => !ids.has(card.id))];
    const result: MergedH1Cards<typeof reports> = { ...raw, reports: reports.slice(0, limit), totalMatches: raw.totalMatches + approved.totalMatches, totalMatchesIsUpperBound: true, reviewedReferencesConfigured: true, truncated: raw.truncated || approved.truncated || reports.length > limit };
    for (;;) {
      for (let index = 0; index < 8; index++) { const bytes = Buffer.byteLength(JSON.stringify(result)); if (result.bytes === bytes) break; result.bytes = bytes; }
      if (Buffer.byteLength(JSON.stringify(result)) <= maximum) return result;
      if (!result.reports.length) return raw;
      result.reports.pop(); result.truncated = true;
    }
  }
  private searchCards(input: H1SearchInput): Record<string, any> {
    const source = this.sourceCards(input);
    if (!this.methods) return source;
    const eligibility = new Map<string, boolean>();
    const isEligible = (id: string): boolean => { if (!eligibility.has(id)) eligibility.set(id, this.reviewedEligible(id)); return eligibility.get(id)!; };
    const methods = this.methods.search({ query: input.query ?? "", limit: input.limit, maxBytes: input.maxBytes, reportIds: this.selection(), isEligible });
    return mergePrivateH1Cards(source, methods, input);
  }
  search(query: string, limit = 3): unknown {
    if (typeof query !== "string" || !query.trim() || query.length > 256 || !Number.isSafeInteger(limit) || limit < 1 || limit > 5) throw new Error("HackerOne search requires a short query and limit1..5");
    const normalized = query.trim().replace(/\s+/g, " ").toLowerCase(), key = "search:" + sha256(canonical({ query: normalized, limit }));
    const admission = this.admit("search", key); if (!("state" in admission)) return admission;
    const { state, remaining } = admission as { state: BudgetState; remaining: number };
    const select = () => this.searchCards({ query: normalized, limit, maxBytes: Math.min(2048, remaining), reportIds: this.selection() });
    const result = this.bundle ? this.bundle.withReadOperation(select) : select();
    state.selected = [...new Set([...state.selected, ...result.reports.map((report: { id: string }) => report.id)])];
    if (this.methods) state.selectedMethods = [...new Set([...(state.selectedMethods ?? []), ...result.reports.flatMap((card: any) => card.sections.map((section: any) => /^private_method_(mth_[a-f0-9]{16})$/.exec(section.id)?.[1]).filter(Boolean))])];
    return this.deliver(state, key, result);
  }
  read(input: H1ReadInput): unknown {
    if (!input || typeof input !== "object" || typeof input.section !== "string" || input.section.length > 64 || input.cursor !== undefined && (typeof input.cursor !== "string" || input.cursor.length > 256)) throw new Error("Invalid HackerOne section selection");
    const reportId = h1ReportId(input.reportId);
    if (this.config.reportIds !== "all-local" && !this.config.reportIds.includes(reportId)) throw new Error("Report is outside the explicit local allowlist");
    if (!this.state().selected.includes(reportId)) return { status: "search_and_select_report_first" };
    if (input.focus !== undefined && !["overview", "reproduction", "impact", "conditions"].includes(input.focus)) throw new Error("Unknown source section focus");
    const maxBytes = input.maxBytes ?? 3072;
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1024 || maxBytes > 4096) throw new Error("HackerOne read maxBytes must be1024..4096");
    const methodMatch = /^private_method_(mth_[a-f0-9]{16})$/.exec(input.section);
    if (methodMatch && !this.methods) return { status: "private_method_requires_skill_rag" };
    if (methodMatch && !this.state().selectedMethods?.includes(methodMatch[1])) return { status: "search_and_select_method_first" };
    const key = "read:" + sha256(canonical({ reportId, section: input.section, focus: input.focus ?? null, cursor: input.cursor ?? null }));
    const admission = this.admit("read", key); if (!("state" in admission)) return admission;
    const { state, remaining } = admission as { state: BudgetState; remaining: number };
    if (remaining < 1024) return { status: "reference_budget_exhausted" };
    if (methodMatch) {
      if (!this.methods) throw new Error("Private method profile changed during read admission");
      const methodId = methodMatch[1];
      const reports = this.methods.sourceReportIds(methodId);
      if (!reports.length || reports.some(id => this.config.reportIds !== "all-local" && !this.config.reportIds.includes(id) || !this.reviewedEligible(id))) return { status: "current_source_requires_new_review" };
      const request = { reportId, methodId, ...(input.focus === undefined ? {} : { focus: input.focus }), ...(input.cursor === undefined ? {} : { cursor: input.cursor }), maxBytes: Math.min(maxBytes, remaining) };
      const result = this.methods.read(request);
      if (result.status === "available") {
        const chunkKey = "private-method-view:" + sha256(canonical({ reportId, methodId, bundleSha256: result.bundleSha256, methodSha256: result.methodSha256, viewSha256: result.viewSha256 }));
        if (state.delivered[chunkKey]) return { status: "already_delivered", referenceSha256: state.delivered[chunkKey] };
        const snapshot = this.methods.getProofSnapshot(request);
        if (JSON.stringify(snapshot.result) !== JSON.stringify(result)) throw new Error("Private method changed during evidence preservation");
        const digest = sha256(JSON.stringify(result)), path = join(this.run.dir, "evidence", "h1-methods", digest + ".proof.json"), bytes = JSON.stringify(snapshot) + "\n";
        if (Buffer.byteLength(bytes) > H1_REVIEWED_PROOF_MAX_BYTES) throw new Error("Private method portable proof exceeds its host byte bound");
        if (existsSync(inside(path))) { if (readProject(path) !== bytes) throw new Error("Private method proof changed"); } else writeExclusive(path, bytes);
        state.delivered[chunkKey] = digest;
      }
      return this.deliver(state, key, result);
    }
    if (input.section === "reviewed_report_0") {
      if (!this.reviewed) return { status: "reviewed_bundle_not_configured" };
      if (!this.reviewedEligible(reportId)) return { status: "current_source_requires_new_review" };
      const request = { ...input, reportId, section: "reviewed_report_0" as const, maxBytes: Math.min(maxBytes, remaining) };
      const result = this.reviewed.read(request);
      if (result.status === "available") {
        const chunkKey = "reviewed-view:" + sha256(canonical({ reportId, bundleSha256: result.bundleSha256, cardSha256: result.cardSha256, viewSha256: result.viewSha256 }));
        if (state.delivered[chunkKey]) return { status: "already_delivered", referenceSha256: state.delivered[chunkKey] };
        const snapshot = this.reviewed.getProofSnapshot(request);
        if (JSON.stringify(snapshot.result) !== JSON.stringify(result)) throw new Error("Reviewed reference changed during evidence preservation");
        assertH1PortableSnapshotBounds(snapshot); decodeH1ReviewedSubset(snapshot.bundle);
        const digest = sha256(JSON.stringify(result)), path = join(this.run.dir, "evidence", "h1-reviewed", digest + ".proof.json"), bytes = JSON.stringify(snapshot) + "\n";
        if (Buffer.byteLength(bytes) > H1_REVIEWED_PROOF_MAX_BYTES) throw new Error("Reviewed reference portable proof exceeds its host evidence byte bound");
        if (existsSync(inside(path))) { if (readProject(path) !== bytes) throw new Error("Reviewed reference proof changed"); } else writeExclusive(path, bytes);
        state.delivered[chunkKey] = digest;
      }
      return this.deliver(state, key, result);
    }
    const isConverted = ["mirror_markdown_0", "mirror_text_0"].includes(input.section);
    if (isConverted && this.archive.latest(reportId)) return { status: "primary_version_present_no_converted_fallback" };
    const result = (isConverted ? this.markdown : this.archive).read({ ...input, reportId, maxBytes: Math.min(maxBytes, remaining) });
    if ("excerptSha256" in result && result.excerptSha256) {
      const chunkKey = "chunk:" + result.excerptSha256;
      if (state.delivered[chunkKey]) return { status: "already_delivered", referenceSha256: state.delivered[chunkKey] };
      state.delivered[chunkKey] = sha256(JSON.stringify(result));
    }
    this.preserveSource(reportId, isConverted, result);
    return this.deliver(state, key, result);
  }
}
