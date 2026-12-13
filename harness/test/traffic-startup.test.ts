import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import type { Subprocess } from "bun";
import { join } from "node:path";
import { directory, newId, ROOT, STATE } from "../src/paths";
import { RequestAdmission } from "../src/policy";
import type { RunConfig } from "../src/types";

test("a second process waits for the shared traffic writer before initializing", async () => {
  const config: RunConfig = { schemaVersion: 1, programId: newId("traffic_startup"), profile: "baseline", objective: "shared traffic startup regression", targets: [{ id: "local", origin: "http://127.0.0.1:9", pathPrefixes: ["/"], methods: ["GET"], allowLocal: true }], actors: [], cases: [], rate: { globalRps: 2, perHostRps: 1 }, maxRequests: 2, timeoutSeconds: 1, knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [] };
  const first = new RequestAdmission(config);
  const db = new Database(join(STATE, "traffic.sqlite"), { readwrite: true, create: false });
  db.exec("PRAGMA busy_timeout=5000");
  let locked = false;
  let child: Subprocess<"ignore", "pipe", "pipe"> | undefined;
  try {
    db.exec("BEGIN IMMEDIATE");
    locked = true;
    const modulePath = new URL("../src/policy.ts", import.meta.url).pathname;
    const script = `import { RequestAdmission } from ${JSON.stringify(modulePath)}; process.stdout.write("initializing\\n"); const admission = new RequestAdmission(${JSON.stringify(config)}); admission.close();`;
    child = Bun.spawn([process.execPath, "--eval", script], { cwd: ROOT, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: directory(join(STATE, "home")), TMPDIR: directory(join(STATE, "tmp")) }, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    const reader = (child.stdout as ReadableStream<Uint8Array>).getReader();
    const ready = await reader.read();
    expect(new TextDecoder().decode(ready.value)).toContain("initializing");
    reader.releaseLock();
    // SQLite's cross-process busy_timeout uses the platform clock, not JS fake timers.
    await Bun.sleep(100);
    db.exec("COMMIT");
    locked = false;
    const code = await child.exited;
    const stderr = await new Response(child.stderr as ReadableStream<Uint8Array>).text();
    if (code !== 0) throw new Error(`Shared traffic initialization failed: ${stderr}`);
    expect(code).toBe(0);
  } finally {
    if (locked) db.exec("ROLLBACK");
    if (child && child.exitCode === null) { child.kill(); await child.exited; }
    db.query("DELETE FROM dispatches WHERE program=?").run(config.programId);
    db.query("DELETE FROM policies WHERE program=?").run(config.programId);
    db.close(); first.close();
  }
}, 10000);
