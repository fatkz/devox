import { relative, sep, join, dirname } from "node:path";
import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import type { H1Config } from "./h1-config";
import { H1MarkdownStore } from "./h1-markdown";
import { h1ReferenceFingerprint, reviewedH1SourceEligible } from "./h1-runtime";
import { H1Store } from "./h1-store";
import { inside, sha256 } from "./paths";
import { loadReviewedH1Bundle } from "./h1-reviewed-bundle";
import type { H1SearchCardRecord } from "./h1-staging-schema";

export interface H1ReferenceHoldoutInput {
  config: H1Config;
  expectedFingerprint: string;
  manifestPath: string;
  digests: string[];
}
export interface H1ReferenceHoldoutSummary {
  fingerprint: string;
  referencesChecked: number;
  exactMatches: number;
  bodyAccess: H1Config["bodyAccess"];
  scope: "exact-admitted-source-and-section-digests-only-not-semantic-deduplication" | "metadata-only-no-body-admission" | "exact-admitted-source-section-and-reviewed-field-digests-only-not-semantic-deduplication";
}

function convertedSource(record: { paths: { raw: string }; sourceBytes: number; sourceSha256: string }): Buffer {
  const failure = (): never => { throw new Error("HackerOne converted source integrity check failed during holdout check"); };
  const fd = openSync(inside(record.paths.raw), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 1024 * 1024 || stat.size !== record.sourceBytes) failure();
    const bytes = Buffer.alloc(stat.size + 1); let size = 0;
    while (size < bytes.length) { const count = readSync(fd, bytes, size, bytes.length - size, null); if (!count) break; size += count; }
    if (size !== record.sourceBytes) failure();
    const raw = bytes.subarray(0, size); if (sha256(raw) !== record.sourceSha256) failure();
    return raw;
  } finally { closeSync(fd); }
}
function exactRangeHashes(raw: Buffer, ranges: object): string[] {
  const output = new Set<string>(), values = Object.values(ranges);
  if (values.length > 64) throw new Error("HackerOne converted source range count exceeds holdout bound");
  const add = (bytes: Buffer): void => {
    let text: string;
    try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
    catch { throw new Error("HackerOne converted source range is not complete UTF-8"); }
    const normalized = text.replace(/\r\n?/g, "\n");
    for (const value of [text, text.trim(), normalized, normalized.trim()]) output.add(sha256(value));
  };
  for (const range of values) {
    if (!range || !Number.isSafeInteger(range.startByte) || !Number.isSafeInteger(range.endByte) || range.startByte < 0 || range.endByte < range.startByte || range.endByte > raw.length) throw new Error("HackerOne converted source range is invalid during holdout check");
    const bytes = raw.subarray(range.startByte, range.endByte); add(bytes);
    // Markdown ranges include their original heading; the field content after
    // that one heading is also an exact source span. TXT Summary ranges already
    // start after the label. This is not arbitrary substring/paraphrase search.
    const heading = /^(?:\uFEFF)? {0,3}#{1,6}[\t ]+[^\r\n]*(?:\r\n?|\n)/.exec(bytes.toString("utf8"));
    if (heading) add(bytes.subarray(Buffer.byteLength(heading[0])));
  }
  return [...output];
}

/** Host-only evaluation check. Never returns manifest labels or source text. */
export function guardH1ReferenceHoldout(input: H1ReferenceHoldoutInput): H1ReferenceHoldoutSummary {
  const { config } = input, directory = inside(config.directory), manifest = inside(input.manifestPath);
  const location = relative(directory, manifest);
  if (!location || location !== ".." && !location.startsWith(`..${sep}`)) throw new Error("Evaluation manifest must remain outside the HackerOne archive directory");
  if (config.reviewedBundle) {
    const location = relative(dirname(inside(config.reviewedBundle.manifestPath)), manifest);
    if (!location || location !== ".." && !location.startsWith(`..${sep}`)) throw new Error("Evaluation manifest must remain outside the reviewed reference bundle");
  }
  if (!/^[a-f0-9]{64}$/.test(input.expectedFingerprint) || !Array.isArray(input.digests) || input.digests.length !== 3 || input.digests.some(value => typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value))) throw new Error("HackerOne holdout requires the bound archive fingerprint and three exact manifest SHA-256 digests");
  const checkFingerprint = (): void => { if (h1ReferenceFingerprint(config) !== input.expectedFingerprint) throw new Error("HackerOne archive changed during evaluation holdout check"); };
  checkFingerprint();
  const summary: H1ReferenceHoldoutSummary = { fingerprint: input.expectedFingerprint, referencesChecked: 0, exactMatches: 0,
    bodyAccess: config.bodyAccess, scope: config.bodyAccess === "metadata-only" ? "metadata-only-no-body-admission" : "exact-admitted-source-and-section-digests-only-not-semantic-deduplication" };
  if (config.bodyAccess === "private-reference") {
    const wanted = new Set(input.digests), archive = new H1Store({ directory }), markdown = new H1MarkdownStore({ directory: join(directory, "markdown-references") });
    const json = config.reportIds === "all-local" ? archive.list() : config.reportIds.flatMap(id => { const record = archive.latest(id); return record ? [record] : []; });
    const jsonIds = new Set(json.map(record => record.reportId));
    for (const record of json) {
      if (!record.publicConfirmed || !record.rawStored || !["full_description", "summary_only"].includes(record.availability)) continue;
      summary.referencesChecked++;
      const hashes = [record.responseSha256, ...record.sections.flatMap(section => [section.sha256, section.normalizedSha256])];
      if (hashes.some(hash => wanted.has(hash))) summary.exactMatches++;
    }
    const converted = config.reportIds === "all-local" ? markdown.list() : config.reportIds.flatMap(id => { const record = markdown.latest(id); return record ? [record] : []; });
    for (const record of converted) {
      if (jsonIds.has(record.reportId)) continue; // Any primary observation suppresses converted fallback.
      const raw = convertedSource(record); // Validate original bytes before any range digest is trusted.
      summary.referencesChecked++;
      if ([record.sourceSha256, ...record.sections.map(section => section.sha256), ...exactRangeHashes(raw, record.sourceSections)].some(hash => wanted.has(hash))) summary.exactMatches++;
    }
  }
  if (config.reviewedBundle) {
    const bundle = loadReviewedH1Bundle(config.reviewedBundle), wanted = new Set(input.digests), archive = new H1Store({ directory }), markdown = new H1MarkdownStore({ directory: join(directory, "markdown-references") });
    const searchesByCard = new Map<string, H1SearchCardRecord[]>();
    for (const search of bundle.searchCards.values()) { const group = searchesByCard.get(search.reportCardId) ?? []; group.push(search); searchesByCard.set(search.reportCardId, group); }
    const reportHashes = new Map([...bundle.reportCards.values()].map(card => [card.reportId, card.sourceIds.map(id => bundle.sources.get(id)!.sourceSha256)]));
    const eligible = (id: string): boolean => (config.reportIds === "all-local" || config.reportIds.includes(id)) && reviewedH1SourceEligible(reportHashes.get(id) ?? [], archive, markdown, id);
    const hashes = (text: string): string[] => { const normalized = text.replace(/\r\n?/g, "\n"); return [text, text.trim(), normalized, normalized.trim()].map(value => sha256(value)); };
    for (const card of bundle.reportCards.values()) {
      if (config.reportIds !== "all-local" && !config.reportIds.includes(card.reportId)) continue;
      const sourceHashes = card.sourceIds.map(id => bundle.sources.get(id)!.sourceSha256);
      if (!reviewedH1SourceEligible(sourceHashes, archive, markdown, card.reportId)) continue;
      const texts = (searchesByCard.get(card.cardId) ?? []).flatMap(search => [search.title, search.headline, ...search.keywords, ...search.preconditions]).filter((value): value is string => typeof value === "string");
      if (config.bodyAccess === "private-reference") texts.push(...Object.values(card.facts).flatMap(fact => [fact.value, fact.note]).filter((value): value is string => typeof value === "string"));
      summary.referencesChecked++;
      if (texts.some(text => hashes(text).some(hash => wanted.has(hash)))) summary.exactMatches++;
    }
    if (config.bodyAccess === "private-reference" && config.methodIds?.length) for (const id of config.methodIds) {
      const method = bundle.methods.get(id);
      if (!method) throw new Error("HackerOne holdout selected a private method that has not been admitted");
      if (!method.sourceReportIds.every(eligible)) continue;
      const texts: string[] = [], collect = (value: unknown): void => { if (typeof value === "string") texts.push(value); else if (Array.isArray(value)) value.forEach(collect); else if (value && typeof value === "object") Object.values(value).forEach(collect); };
      collect({ title: method.title, applicability: method.applicability, invariant: method.invariant, sourceMechanism: method.sourceMechanism, controlledChecks: method.controlledChecks, falsePositiveConditions: method.falsePositiveConditions, stopConditions: method.stopConditions, capabilityNeeds: method.capabilityNeeds, limitations: method.limitations });
      summary.referencesChecked++;
      if (texts.some(text => hashes(text).some(hash => wanted.has(hash))) || wanted.has(sha256(bundle.privateSkill(id)))) summary.exactMatches++;
    }
    bundle.assertUnchanged(); summary.scope = "exact-admitted-source-section-and-reviewed-field-digests-only-not-semantic-deduplication";
  }
  checkFingerprint();
  if (summary.exactMatches) throw new Error("Evaluation manifest exact content is admitted to HackerOne references; evaluation-only holdout violated");
  return summary;
}
