import { expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { acquireRunLease } from "../src/lease";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { RunStore } from "../src/store";

test("a second live controller cannot resume or alter the same run", () => {
  const fixture = createOfflineSystemFixture("fixed");
  const store = new RunStore(fixture.config);
  const release = acquireRunLease(store.id);
  try {
    expect(() => acquireRunLease(store.id)).toThrow("Run is already owned by a live controller");
    expect(store.get("generation")).toBe("1");
  } finally {
    release(); store.close(); rmSync(store.dir, { recursive: true, force: true });
  }
});
