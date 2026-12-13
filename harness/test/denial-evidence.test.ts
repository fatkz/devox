import { expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { HttpBroker } from "../src/broker";
import { validateCase } from "../src/checker";
import { startLab, type LabMode } from "../src/lab";
import { RunStore } from "../src/store";

test.each([
  ["vulnerable", "confirmed"],
  ["public", "ruled_out"],
] as const)("HTTP 403 data is semantic evidence, including negative controls (%s)", async (mode, expected) => {
  const lab = startLab(mode as LabMode);
  const previous = Object.fromEntries(Object.keys(lab.secrets).map(key => [key, process.env[key]]));
  Object.assign(process.env, lab.secrets);
  const proxy = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: async request => {
    const path = new URL(request.url).pathname;
    const authorization = request.headers.get("authorization");
    const upstream = await fetch(new URL(path, lab.server.url), { headers: authorization ? { Authorization: authorization } : {}, redirect: "error" });
    const concealedLeak = path === "/objects/a" && authorization !== `Bearer ${lab.secrets.HARNESS_ACTOR_A}` && upstream.status === 200;
    return new Response(await upstream.arrayBuffer(), { status: concealedLeak ? 403 : upstream.status, headers: { "Content-Type": "application/json" } });
  } });
  const config = { ...lab.config, targets: [{ ...lab.config.targets[0], origin: proxy.url.origin }], cases: [lab.config.cases[0]] };
  const store = new RunStore(config);
  const broker = new HttpBroker(config, store);
  try {
    const result = await validateCase(config.cases[0], broker, store, null);
    expect(result.verdict).toBe(expected);
    const probe = result.receiptIds.map(id => store.getReceipt(id)!).find(receipt => receipt.request.actor === "b" && receipt.request.path === "/objects/a");
    expect(probe?.status).toBe(403);
    const witness = config.cases[0].witness;
    if (!("equals" in witness)) throw new Error("This denial-status fixture requires its scalar legacy witness");
    expect(probe?.body).toContain(String(witness.equals));
    expect(result.checks.forbiddenEffect).toBe(true);
    expect(result.checks.negativeControls).toBe(mode !== "public");
  } finally {
    broker.close(); store.close(); proxy.stop(true); lab.stop(); rmSync(store.dir, { recursive: true, force: true });
    for (const [key, value] of Object.entries(previous)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
  }
});
