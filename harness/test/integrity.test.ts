import { expect, test } from "bun:test";
import { join } from "node:path";
import { rmSync, writeFileSync } from "node:fs";
import { HttpBroker } from "../src/broker";
import { startLab } from "../src/lab";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";

test("sealed report detects changed raw response bytes rather than accepting a saved verdict", async () => {
  const lab = startLab("fixed");
  const store = new RunStore({ ...lab.config, cases: [] });
  const broker = new HttpBroker(store.config, store);
  try {
    const receipt = await broker.request({ target: "lab", actor: "anonymous", path: "/" }, "researcher", "integrity-regression");
    expect(receipt.status).toBe(200);
    store.finish();
    expect(verifyRun(store.id).receipts).toBe(1);
    writeFileSync(join(store.dir, receipt.bodyPath!), '{"modified":true}');
    expect(() => verifyRun(store.id)).toThrow("Evidence integrity mismatch");
  } finally {
    broker.close(); store.close(); lab.stop(); rmSync(store.dir, { recursive: true, force: true });
  }
});

