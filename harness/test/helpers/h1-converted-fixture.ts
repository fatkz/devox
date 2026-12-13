import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { sha256, writeJson } from "../../src/paths";
import type { H1FragmentRecord, H1SourceRecord } from "../../src/h1-staging-schema";
import { createReviewedFixture, sealReviewedRecord } from "./h1-reviewed-fixture";

// Owned synthetic Markdown only; never opens the producer's staging or raw archive.
export function createConvertedFixture(options: {
  summary?: string; details?: string;
  availability?: H1SourceRecord["contentAvailability"];
  sectionKind?: H1FragmentRecord["sectionKind"];
} = {}) {
  const f = createReviewedFixture();
  const body = `# Synthetic source\n## Program Summary\n${options.summary ?? "*No program summary available.*"}\n## Vulnerability Details\n${options.details ?? "*No vulnerability information available.*"}\n`;
  const raw = Buffer.from(body), repository = "ajaysenr/HackerOne-Disclosed-Reports", path = "reports/111.md";
  const git = createHash("sha1").update(`blob ${raw.length}\0`).update(raw).digest("hex"), commit = "a".repeat(40), treeSha = "b".repeat(40);
  const manifest = { schemaVersion: 1, repository, commit, treeSha, truncated: false, files: [{ path, sha: git, size: raw.length, type: "blob", mode: "100644" }] };
  writeJson(f.manifestPath, manifest);
  writeFileSync(f.batchPath, JSON.stringify({ index: 0, path, gitBlobSha1: git, expectedBytes: raw.length, body }) + "\n");
  const manifestSha256 = sha256(readFileSync(f.manifestPath));
  writeJson(f.snapshotPath, { schemaVersion: 1, sourceGroups: [{ directory: f.rawDirectory, repository, commit, treeSha, manifestPath: f.manifestPath, manifestSha256,
    batchProofs: [{ path: f.batchPath, sha256: sha256(readFileSync(f.batchPath)), rows: 1 }] }] });
  writeJson(f.pointerPath, { schemaVersion: 1, kind: "raw-download-latest-pointer", artifact: f.snapshotPath, sha256: sha256(readFileSync(f.snapshotPath)) });
  f.sources.splice(1); f.fragments.splice(1); f.inventories.splice(1);
  const source = f.sources[0], availability = options.availability ?? "unconfirmed";
  Object.assign(source, { sourceFormat: "converted_markdown", sourceSha256: sha256(raw), sourceBytes: raw.length, sourcePublicFlag: null, contentAvailability: availability });
  Object.assign(source.locator, { repository, commit, treeSha, path, gitBlobSha1: git, manifestSha256 }); sealReviewedRecord(source);
  const fragment = f.fragments[0], sectionKind = options.sectionKind ?? "converted_details";
  const start = Buffer.byteLength(body.slice(0, body.indexOf(sectionKind === "converted_program_summary" ? "## Program Summary" : "## Vulnerability Details")));
  const end = sectionKind === "converted_program_summary" ? Buffer.byteLength(body.slice(0, body.indexOf("## Vulnerability Details"))) : raw.length;
  const excerpt = raw.subarray(start, end);
  Object.assign(fragment, { sourceId: source.sourceId, sourceSha256: source.sourceSha256, sectionKind, sectionPointer: "raw-markdown", coordinateSpace: "raw-source-utf8",
    sectionSha256: sha256(raw), startByte: start, endByte: end, excerptBytes: excerpt.length, text: excerpt.toString("utf8"), excerptSha256: sha256(excerpt) }); sealReviewedRecord(fragment);
  Object.assign(f.inventories[0], { sourceIds: [source.sourceId], selectedSourceIds: [source.sourceId], contentAvailability: availability });
  Object.assign(f.card, { sourceIds: [source.sourceId], contentAvailability: availability, evidence: [{ key: "e1", fragmentId: fragment.fragmentId }] });
  f.card.facts.rootCause = { value: "Synthetic technical assertion", basis: "direct", evidenceKeys: ["e1"], note: null };
  Object.assign(f.search, { contentAvailability: availability, fragmentIds: [fragment.fragmentId] });
  f.method.evidence[0].fragmentId = fragment.fragmentId;
  f.raws.clear(); f.raws.set(source.sourceId, raw); f.persist();
  return f;
}
