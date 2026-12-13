import { Database } from "bun:sqlite";
import { isIP } from "node:net";
import { lookup } from "node:dns/promises";
import { join } from "node:path";
import { directory, inside, sha256, STATE } from "./paths";
import type { RequestSpec, RunConfig, Target } from "./types";

export class PolicyError extends Error {}
export interface AdmissionOptions { signal?: AbortSignal; check?: () => unknown }
function checkAdmission(options?: AdmissionOptions): number | undefined {
  const remaining = options?.check?.();
  if (options?.signal?.aborted) throw options.signal.reason instanceof Error ? options.signal.reason : new PolicyError("Target traffic admission was aborted");
  return typeof remaining === "number" && Number.isFinite(remaining) && remaining >= 0 ? Math.floor(remaining) : undefined;
}
async function waitAdmission(milliseconds: number, options?: AdmissionOptions): Promise<void> {
  checkAdmission(options);
  if (!options?.signal) { await Bun.sleep(milliseconds); checkAdmission(options); return; }
  const signal = options.signal;
  await new Promise<void>((resolve, reject) => {
    const cleanup = (): void => { clearTimeout(timer); signal.removeEventListener("abort", abort); };
    const abort = (): void => { cleanup(); try { checkAdmission(options); } catch (error) { reject(error); return; } reject(new PolicyError("Target traffic wait was aborted")); };
    const timer = setTimeout(() => { cleanup(); try { checkAdmission(options); resolve(); } catch (error) { reject(error); } }, milliseconds);
    signal.addEventListener("abort", abort, { once: true }); if (signal.aborted) abort();
  });
}
export function privateAddress(address: string): boolean {
  const ip = address.replace(/^\[|\]$/g, "").toLowerCase();
  if (ip === "::1" || ip === "::" || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb") || ip.startsWith("ff")) return true;
  if (ip.startsWith("::ffff:")) {
    const tail = ip.slice(7);
    if (isIP(tail) === 4) return privateAddress(tail);
    const words = tail.split(":");
    if (words.length === 2 && words.every(word => /^[a-f0-9]{1,4}$/.test(word))) {
      const value = (BigInt(parseInt(words[0], 16)) << 16n) | BigInt(parseInt(words[1], 16));
      return privateAddress([24n, 16n, 8n, 0n].map(shift => Number((value >> shift) & 255n)).join("."));
    }
    return true;
  }
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a === 169 && b === 254 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168 || a === 100 && b >= 64 && b <= 127 || a >= 224;
  }
  return false;
}
export async function authorize(config: RunConfig, spec: RequestSpec): Promise<{ target: Target; url: URL; addresses: { address: string; family: number }[] }> {
  const target = config.targets.find(t => t.id === spec.target);
  if (!target) throw new PolicyError("Unknown target handle");
  if (typeof spec.path !== "string" || !spec.path.startsWith("/") || spec.path.startsWith("//") || /[\\\x00-\x1f\x7f]/.test(spec.path) || spec.path.includes("#")) throw new PolicyError("Only target-relative paths are accepted");
  if (/%(?:2f|5c|00)/i.test(spec.path.split("?", 1)[0])) throw new PolicyError("Ambiguous encoded path separators are outside this HTTP-JSON pilot profile");
  const url = new URL(spec.path, target.origin);
  const method = (spec.method ?? "GET").toUpperCase();
  if (url.origin !== target.origin || !target.methods.includes(method)) throw new PolicyError("Destination or method is outside policy");
  const allowedPath = target.pathPrefixes.some(prefix => prefix === "/" || url.pathname === prefix.replace(/\/$/, "") || url.pathname.startsWith(prefix.replace(/\/$/, "") + "/"));
  if (!allowedPath) throw new PolicyError("Path is outside policy");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const family = isIP(host);
  const records = family ? [{ address: host, family }] : await lookup(host, { all: true });
  if (!records.length || !target.allowLocal && records.some(r => privateAddress(r.address))) throw new PolicyError("Private/local destination requires explicit lab authorization");
  return { target, url, addresses: records };
}

/** Shared across local processes. Counts dispatch admissions, not remote arrival times. */
export class RequestAdmission {
  private readonly db: Database;
  constructor(readonly config: RunConfig, options?: AdmissionOptions) {
    checkAdmission(options);
    directory(STATE);
    checkAdmission(options);
    this.db = new Database(inside(join(STATE, "traffic.sqlite")), { create: true });
    try {
      for (const statement of ["PRAGMA journal_mode=WAL", "CREATE TABLE IF NOT EXISTS policies(program TEXT PRIMARY KEY,digest TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS dispatches(program TEXT NOT NULL,host TEXT NOT NULL,at INTEGER NOT NULL)", "CREATE INDEX IF NOT EXISTS dispatch_time ON dispatches(program,at)"]) {
        this.waitLimit(options); this.db.exec(statement); checkAdmission(options);
      }
      const digest = sha256(JSON.stringify(config.rate));
      this.waitLimit(options);
      this.db.transaction(() => {
        checkAdmission(options);
        const row = this.db.query("SELECT digest FROM policies WHERE program=?").get(config.programId) as { digest: string } | null;
        if (row && row.digest !== digest) throw new PolicyError("This program already has a different shared rate policy; choose a new policy/program revision");
        checkAdmission(options);
        this.db.query("INSERT OR IGNORE INTO policies VALUES(?,?)").run(config.programId, digest);
      }).immediate();
      checkAdmission(options);
    } catch (error) {
      this.db.close(); checkAdmission(options); throw error;
    }
  }
  private waitLimit(options?: AdmissionOptions): void {
    const remaining = checkAdmission(options);
    this.db.exec(`PRAGMA busy_timeout=${remaining === undefined ? 5000 : Math.max(0, Math.min(5000, remaining))}`);
  }
  async acquire(host: string, options?: AdmissionOptions): Promise<void> {
    for (;;) {
      // SQLite's synchronous lock wait cannot be interrupted by an AbortSignal.
      // Bound it before BEGIN IMMEDIATE; the post-wait guard still owns dispatch.
      this.waitLimit(options);
      const wait = this.db.transaction(() => {
        checkAdmission(options);
        const latest = this.db.query("SELECT MAX(at) AS at FROM dispatches WHERE program=?").get(this.config.programId) as { at: number | null };
        const now = Math.max(Date.now(), latest.at ?? 0);
        this.db.query("DELETE FROM dispatches WHERE at<?").run(now - 60000);
        const global = this.db.query("SELECT at FROM dispatches WHERE program=? AND at>? ORDER BY at").all(this.config.programId, now - 1000) as { at: number }[];
        const local = this.db.query("SELECT at FROM dispatches WHERE program=? AND host=? AND at>? ORDER BY at").all(this.config.programId, host, now - 1000) as { at: number }[];
        let delay = 0;
        if (global.length >= this.config.rate.globalRps) delay = Math.max(delay, global[global.length - this.config.rate.globalRps].at + 1001 - now);
        if (local.length >= this.config.rate.perHostRps) delay = Math.max(delay, local[local.length - this.config.rate.perHostRps].at + 1001 - now);
        if (!delay) { checkAdmission(options); this.db.query("INSERT INTO dispatches VALUES(?,?,?)").run(this.config.programId, host, now); }
        return delay;
      }).immediate();
      if (!wait) return;
      await waitAdmission(wait, options);
    }
  }
  close(): void { this.db.close(); }
}
