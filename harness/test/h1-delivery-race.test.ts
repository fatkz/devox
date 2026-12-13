import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { parseH1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { H1Runtime } from "../src/h1-runtime";
import { H1Store } from "../src/h1-store";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { directory, isolateProcess, newId, STATE } from "../src/paths";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";

// Deterministic host-side hooks model another importer appending a version
// between admission and source retrieval. No source HTTP, model or GPU is used.
const stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), paths = new Set<string>(), programs = new Set<string>();
const prior = new Map<string, string | undefined>();
afterEach(() => {
  for (const broker of brokers) broker.close(); brokers.clear();
  for (const store of stores) store.close(); stores.clear();
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of prior) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } prior.clear();
  if (programs.size) {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } }
    finally { db.close(); programs.clear(); }
  }
});
function save(archive: H1Store, version: 1 | 2): void {
  const body = JSON.stringify({ id: "111", public: true, title: `Authorization public version ${version}`,
    vulnerability_information: `## Overview\nPUBLIC_VERSION_${version}_SENTINEL\n` });
  archive.recordFetch({ reportId: "111", raw: body, normalized: normalizeH1Report("111", { body, fetch: {
    url: "https://hackerone.com/reports/111.json", checkedAt: `2026-10-26T12:0${version}:00.000Z`, statusCode: 200, transport: "synthetic-test",
  } }) });
}
async function setup() {
  isolateProcess();
  const root = directory(`.state/harness/tests/${newId("h1_delivery_race")}`); paths.add(root);
  const archive = new H1Store({ directory: join(root, "cache"), bodyAccess: "private-reference" }); save(archive, 1);
  const offline = createOfflineSystemFixture("fixed");
  for (const [key, value] of Object.entries(offline.env)) { if (!prior.has(key)) prior.set(key, process.env[key]); process.env[key] = value; }
  const h1 = parseH1Config({ directory: archive.directory, reportIds: ["111"], bodyAccess: "private-reference" });
  const config: RunConfig = { ...offline.config, profile: "rag", cases: [], model: undefined, labReset: undefined, targetState: undefined, hackerone: h1 };
  const store = new RunStore(config); stores.add(store); paths.add(store.dir); programs.add(config.programId);
  const broker = new HttpBroker(config, store, { transport: offline.targetTransport }); brokers.add(broker);
  const runtime = new H1Runtime(h1, store);
  await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("h1_race_observe"));
  return { archive, offline, store, runtime };
}
const state = (store: RunStore): any => JSON.parse(store.get("h1_context_budget")!);
const deliveries = (store: RunStore): any[] => store.db.query("SELECT data FROM events WHERE kind='h1_reference_delivered' ORDER BY seq").all() as any[];

test("public cache append during metadata search cannot deliver cards under the old archive fingerprint", async () => {
  const f = await setup(), original = H1Store.prototype.search;
  let changed = false, returned: unknown;
  H1Store.prototype.search = function (input) {
    if (this.directory === f.archive.directory && !changed) { changed = true; save(f.archive, 2); }
    return original.call(this, input);
  };
  try {
    expect(() => { returned = f.runtime.search("authorization", 1); }).toThrow("archive changed before reference delivery");
    expect(changed).toBe(true); expect(returned).toBeUndefined(); expect(deliveries(f.store)).toHaveLength(0);
    expect(state(f.store).bytes).toBe(0); expect(state(f.store).selected).toEqual([]); expect(state(f.store).delivered).toEqual({});
    expect(state(f.store).searches).toBe(1); expect(f.offline.statistics.networkCalls).toBe(0);
  } finally { H1Store.prototype.search = original; }
});

test("public cache append during section read cannot deliver new source bytes under the old archive fingerprint", async () => {
  const f = await setup(); f.runtime.search("111", 1);
  const before = state(f.store), original = H1Store.prototype.read;
  let changed = false, returned: unknown;
  H1Store.prototype.read = function (input) {
    if (this.directory === f.archive.directory && !changed) { changed = true; save(f.archive, 2); }
    return original.call(this, input);
  };
  try {
    expect(() => { returned = f.runtime.read({ reportId: "111", section: "description_0", maxBytes: 2048 }); }).toThrow("archive changed before reference delivery");
    expect(changed).toBe(true); expect(returned).toBeUndefined(); expect(deliveries(f.store)).toHaveLength(1);
    expect(JSON.parse(deliveries(f.store)[0].data).kind).toBe("search");
    expect(state(f.store).bytes).toBe(before.bytes); expect(state(f.store).delivered).toEqual(before.delivered);
    expect(state(f.store).reads).toBe(1); expect(f.offline.statistics.networkCalls).toBe(0);
  } finally { H1Store.prototype.read = original; }
});
