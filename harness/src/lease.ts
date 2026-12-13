import { Database } from "bun:sqlite";
import { join } from "node:path";
import { inside, newId } from "./paths";
import { runDirectory } from "./report";

/** One controller owns a run at a time; a dead host does not authorize replay. */
export function acquireRunLease(runId: string): () => void {
  const db = new Database(inside(join(runDirectory(runId), "run.sqlite")), { create: false, readwrite: true });
  db.exec("PRAGMA busy_timeout=5000");
  const identity = JSON.stringify({ schemaVersion: 1, pid: process.pid, token: newId("host"), startedAt: new Date().toISOString() });
  try {
    db.transaction(() => {
      const previous = db.query("SELECT value FROM meta WHERE key='controller_lease'").get() as { value: string } | null;
      if (previous) {
        const owner = JSON.parse(previous.value) as { pid: number };
        if (!Number.isSafeInteger(owner.pid) || owner.pid <= 0) throw new Error("Invalid run owner record; automatic takeover is denied");
        try { process.kill(owner.pid, 0); throw new Error("Run is already owned by a live controller"); } catch (alive) {
          if ((alive as NodeJS.ErrnoException).code !== "ESRCH") throw alive;
        }
      }
      db.query("INSERT INTO meta(key,value) VALUES('controller_lease',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(identity);
    }).immediate();
  } catch (error) { db.close(); throw error; }
  return () => {
    try {
      const changed = db.query("DELETE FROM meta WHERE key='controller_lease' AND value=?").run(identity);
      if (changed.changes !== 1) throw new Error("Run ownership was lost");
    } finally { db.close(); }
  };
}
