import { afterEach, expect, test } from "bun:test";
import { join, dirname } from "node:path";
import { createReviewedFixture } from "./helpers/h1-reviewed-fixture";
import { parseH1Config } from "../src/h1-config";
import { guardH1ReferenceHoldout } from "../src/h1-holdout";
import { h1ReferenceFingerprint } from "../src/h1-runtime";
import { inside, sha256 } from "../src/paths";

const fixtures = new Set<ReturnType<typeof createReviewedFixture>>();
afterEach(() => { for (const f of fixtures) f.cleanup(); fixtures.clear(); });
const target = '{\n"evaluation_only":"DERIVED_HOLDOUT_SENTINEL"\n}';
function setup(field: "value" | "note" | "search", bodyAccess: "metadata-only" | "private-reference" = "private-reference") {
  const f = createReviewedFixture(); fixtures.add(f);
  if (field === "value") f.card.facts.summary.value = "\r\n" + target.replace(/\n/g, "\r\n") + "\r\n";
  if (field === "note") f.card.facts.summary.note = target;
  if (field === "search") f.search.headline = target;
  const pin = f.admit(), config = parseH1Config({ reviewedBundle: pin, directory: join(f.root, "cache"), bodyAccess, reportIds: [f.card.reportId] });
  const check = (manifestPath = join(f.root, "evaluation-only.json")) => guardH1ReferenceHoldout({ config, expectedFingerprint: h1ReferenceFingerprint(config), manifestPath, digests: [sha256(target), sha256("unused1"), sha256("unused2")] });
  return { f, pin, config, check };
}

test("exact approved field values and notes are covered by evaluation holdout, including CRLF and trim variants", () => {
  for (const field of ["value", "note"] as const) expect(() => setup(field).check()).toThrow("holdout violated");
});

test("searchable derived metadata participates even when body access is metadata-only", () => {
  expect(() => setup("search", "metadata-only").check()).toThrow("holdout violated");
  const bodyOnly = setup("note", "metadata-only"), result = bodyOnly.check();
  expect(result.referencesChecked).toBe(1); expect(result.exactMatches).toBe(0); expect(JSON.stringify(result)).not.toContain("DERIVED_HOLDOUT_SENTINEL");
});

test("explicit allowlists omit unrelated approved cards and evaluation labels stay outside the selected bundle", () => {
  const f = setup("value"); f.config.reportIds = ["999"];
  expect(f.check().referencesChecked).toBe(0);
  expect(() => f.check(join(dirname(inside(f.pin.manifestPath)), "evaluation-only.json"))).toThrow("outside the reviewed reference bundle");
});
