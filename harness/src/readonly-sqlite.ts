import { constants, Database } from "bun:sqlite";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  openSync,
  readSync,
  statSync,
} from "node:fs";
import { pathToFileURL } from "node:url";
import { inside } from "./paths";

export type ReadOnlyMode = "wal-readonly" | "immutable-snapshot";
export type ReadOnlyDatabaseFailure =
  | "missing"
  | "pending-wal"
  | "unreadable"
  | "integrity";

export class ReadOnlyProjectDatabaseError extends Error {
  constructor(readonly code: ReadOnlyDatabaseFailure) {
    super(`Project read-only SQLite: ${code}`);
    this.name = "ReadOnlyProjectDatabaseError";
  }
}

function attempt(uri: string): Database | null {
  let db: Database | undefined;
  try {
    db = new Database(
      uri,
      constants.SQLITE_OPEN_READONLY | constants.SQLITE_OPEN_URI,
    );
    db.exec("PRAGMA query_only=ON");
    db.query("SELECT count(*) AS c FROM sqlite_master").get();
    return db;
  } catch {
    // A failed close is not converted into a successful fallback.
    db?.close();
    return null;
  }
}

export function openReadOnlyProjectDatabase(input: string): {
  db: Database;
  readMode: ReadOnlyMode;
} {
  const path = inside(input);
  if (!existsSync(path)) {
    throw new ReadOnlyProjectDatabaseError("missing");
  }

  const wal = inside(`${path}-wal`);
  const shm = inside(`${path}-shm`);
  const url = pathToFileURL(path).href;
  let walWithoutSidecars = false;

  if (!existsSync(wal) || !existsSync(shm)) {
    const fd = openSync(
      path,
      fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW,
    );
    try {
      const versions = Buffer.allocUnsafe(2);
      walWithoutSidecars =
        readSync(fd, versions, 0, 2, 18) === 2 &&
        versions[0] === 2 &&
        versions[1] === 2;
    } finally {
      closeSync(fd);
    }
  }

  const live = walWithoutSidecars ? null : attempt(`${url}?mode=ro`);
  if (live) return { db: live, readMode: "wal-readonly" };

  // An immutable view must never hide uncheckpointed committed rows.
  if (existsSync(wal) && statSync(wal).size !== 0) {
    throw new ReadOnlyProjectDatabaseError("pending-wal");
  }

  const snapshot = attempt(`${url}?immutable=1`);
  if (!snapshot) {
    throw new ReadOnlyProjectDatabaseError("unreadable");
  }

  try {
    const result = snapshot.query("PRAGMA quick_check(1)").get();
    if (
      result === null ||
      typeof result !== "object" ||
      !("quick_check" in result) ||
      result.quick_check !== "ok"
    ) {
      throw new ReadOnlyProjectDatabaseError("integrity");
    }
    return { db: snapshot, readMode: "immutable-snapshot" };
  } catch (error) {
    snapshot.close();
    throw error;
  }
}
