import { Database } from "bun:sqlite";
import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { H1Store, type H1FetchRecord } from "./h1-store";
import { h1IdFromUrl, h1ReportId, normalizeH1Report, type H1Availability } from "./h1-format";
import { directory, inside, newId, sha256, writeExclusive, writeJson } from "./paths";

const ORIGIN = "https://hackerone.com";
const PRODUCT = "PublicReportReferenceCollector";
const USER_AGENT = `${PRODUCT}/1.0 (project-local research archive; public disclosed reports only)`;
const MAX_BODY = 1024 * 1024;
const MAX_ROBOTS = 128 * 1024;
const DAY = 86400000;
const HOUR = 3600000;
const HOST = "hackerone.com";
export interface H1CollectInput {
  reportIds?: (string | number)[];
  reportUrls?: string[];
  indexCsvPath?: string;
  offset?: number;
  limit?: number;
  cacheDir?: string;
  maxRequests?: number;
  refresh?: boolean;
  retryUnavailable?: boolean;
  timeoutMs?: number;
  maxTotalMs?: number;
}
export interface H1HttpRequest { headers: Record<string, string>; signal: AbortSignal; maxBytes: number }
export interface H1HttpResponse { status: number; headers: Record<string, string>; body: Uint8Array; truncated?: boolean; finalUrl?: string }
export type H1HttpAdapter = (url: string, request: H1HttpRequest) => Promise<H1HttpResponse>;
export interface H1CollectorRuntime {
  /** Test adapters are always recorded as synthetic, never anonymous live evidence. */
  transport?: H1HttpAdapter;
  now?: () => number;
  sleep?: (milliseconds: number) => Promise<void>;
  stateDirectory?: string;
}
interface Candidate { id: string; knownPublic: boolean; indexMetadata?: { title?: string; program?: string }; indexSha256?: string }
interface RobotRule { allow: boolean; pattern: string }
interface RobotsPolicy { valid: boolean; issue: string; groups: { agents: string[]; rules: RobotRule[]; delayMs: number }[]; cachedUntil: number }
interface PolicyRecord { schemaVersion: 1; id: string; checkedAt: string; statusCode: number | null; transport: string; responseSha256: string; responseBytes: number; headers: Record<string, string>; policy: RobotsPolicy }
export interface H1CollectResult {
  schemaVersion: 1;
  kind: "bounded-hackerone-public-reference-collection";
  transport: "anonymous-http" | "synthetic-test";
  requests: number;
  maxRequests: number;
  selectedReportIds: string[];
  selection: { totalKnownIds: number; offset: number; limit: number; omittedIds: number; nextOffset: number | null };
  stopReason: string | null;
  robotsReceipt: string | null;
  records: { reportId: string; action: "cached" | "fetched" | "skipped"; availability: H1Availability | null; recordId: string | null; nextAttemptAt: string | null; reason: string | null }[];
  artifact: string;
  rights: "private-public-reference-only; no-shared-db-or-skill-publication";
  limitations: string[];
}
function integer(value: unknown, fallback: number, maximum: number, label: string, minimum = 1): number {
  const result = value === undefined ? fallback : value;
  if (typeof result !== "number" || !Number.isSafeInteger(result) || result < minimum || result > maximum) throw new Error(`Invalid ${label}`);
  return result;
}
function safeHeaders(input: Record<string, string>): Record<string, string> {
  const safe: Record<string, string> = {};
  for (const [name, value] of Object.entries(input)) if (["content-type", "content-length", "retry-after", "cache-control", "etag", "last-modified"].includes(name.toLowerCase()) && typeof value === "string") safe[name.toLowerCase()] = value.slice(0, 1024);
  return safe;
}
function boundedText(path: string, maximum: number): string {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd); if (!stat.isFile() || stat.size > maximum) throw new Error("Collector input exceeds its bounded regular-file contract");
    const bytes = Buffer.alloc(maximum + 1); let length = 0;
    while (length < bytes.length) { const count = readSync(fd, bytes, length, bytes.length - length, null); if (!count) break; length += count; }
    if (length > maximum) throw new Error("Collector input grew beyond its byte budget");
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, length));
  } finally { closeSync(fd); }
}
function parseCsv(input: string): string[][] {
  if (Buffer.byteLength(input) > 4 * MAX_BODY) throw new Error("Public index CSV exceeds4MiB");
  const rows: string[][] = []; let row: string[] = [], field = "", quoted = false, closedQuote = false;
  for (let index = 0; index <= input.length; index++) {
    const char = input[index];
    if (closedQuote && char !== "," && char !== "\n" && char !== "\r" && char !== undefined) throw new Error("Malformed public index CSV after quote");
    if (char === '"') { if (quoted && input[index + 1] === '"') { field += '"'; index++; } else { if (!quoted && field) throw new Error("Malformed public index CSV quote"); quoted = !quoted; if (!quoted) closedQuote = true; } }
    else if ((char === "," || char === "\n" || char === undefined) && !quoted) {
      row.push(field); field = ""; closedQuote = false; if (row.length > 32) throw new Error("Public index CSV exceeds32columns");
      if (char !== ",") { if (row.some(value => value.trim())) rows.push(row); row = []; if (rows.length > 50000) throw new Error("Public index CSV exceeds50000rows"); }
    } else if (char !== "\r" || quoted) { if (char !== undefined) field += char; }
    if (field.length > 4096) throw new Error("Public index CSV field exceeds4096characters");
  }
  if (quoted) throw new Error("Unclosed public index CSV quote"); return rows;
}
function candidates(input: H1CollectInput): Candidate[] {
  if (input.reportIds !== undefined && (!Array.isArray(input.reportIds) || input.reportIds.length > 1000) || input.reportUrls !== undefined && (!Array.isArray(input.reportUrls) || input.reportUrls.length > 1000)) throw new Error("Explicit report inputs must be bounded arrays");
  const rows = new Map<string, Candidate>();
  const add = (value: Candidate): void => { const old = rows.get(value.id); rows.set(value.id, old?.knownPublic ? old : value.knownPublic ? value : old ?? value); };
  for (const value of input.reportIds ?? []) add({ id: h1ReportId(value), knownPublic: false });
  for (const value of input.reportUrls ?? []) add({ id: h1IdFromUrl(value), knownPublic: false });
  if (input.indexCsvPath) {
    const raw = boundedText(input.indexCsvPath, 4 * MAX_BODY), data = parseCsv(raw), header = data.shift()?.map(value => value.replace(/^\uFEFF/, "").trim().toLowerCase().replace(/[ -]+/g, "_"));
    if (!header) throw new Error("Public index CSV has no header");
    const find = (names: string[]): number => header.findIndex(value => names.includes(value));
    const idAt = find(["id", "report_id", "hackerone_report_id"]), urlAt = find(["url", "report_url", "link"]), titleAt = find(["title", "vulnerability_title"]), programAt = find(["program", "program_name", "team", "team_handle"]);
    if (idAt < 0 && urlAt < 0) throw new Error("Public index CSV must explicitly name an ID or canonical report URL column");
    const indexSha256 = sha256(raw);
    for (const row of data) {
      const id = idAt >= 0 && row[idAt]?.trim() ? h1ReportId(row[idAt].trim()) : null;
      const sourceUrl = urlAt >= 0 ? row[urlAt]?.trim() : undefined;
      const urlId = sourceUrl ? h1IdFromUrl(/^hackerone\.com\/reports\/[1-9][0-9]{0,19}(?:\.json)?$/.test(sourceUrl) ? `https://${sourceUrl}` : sourceUrl) : null;
      if (!id && !urlId) continue;
      if (id && urlId && id !== urlId) throw new Error("Public index report ID and URL disagree");
      add({ id: id ?? urlId!, knownPublic: true, indexSha256, indexMetadata: {
        ...(titleAt >= 0 && row[titleAt]?.trim() ? { title: row[titleAt].trim().slice(0, 512) } : {}), ...(programAt >= 0 && row[programAt]?.trim() ? { program: row[programAt].trim().slice(0, 128) } : {}),
      } });
    }
  }
  if (!rows.size) throw new Error("Collector requires explicit known report IDs/URLs or a local public index CSV; no enumeration is performed");
  return [...rows.values()];
}
/** Readonly bounded selection of existing IDs; never creates a network frontier. */
export function listH1Candidates(input: Pick<H1CollectInput, "reportIds" | "reportUrls" | "indexCsvPath">): { reportId: string; knownPublicId: boolean; indexSha256: string | null }[] {
  return candidates(input).map(candidate => ({ reportId: candidate.id, knownPublicId: candidate.knownPublic, indexSha256: candidate.indexSha256 ?? null }));
}
export function planH1Collection(input: H1CollectInput): Pick<H1CollectResult, "selectedReportIds" | "selection"> {
  const all = candidates(input), offset = integer(input.offset, 0, all.length, "known-index offset", 0), limit = integer(input.limit, 32, 32, "report limit");
  const selected = all.slice(offset, offset + limit);
  return { selectedReportIds: selected.map(candidate => candidate.id), selection: { totalKnownIds: all.length, offset, limit, omittedIds: all.length - selected.length, nextOffset: offset + selected.length < all.length ? offset + selected.length : null } };
}
/** Bounded wildcard matcher; no regex from a source policy is executed. */
function ruleMatches(pattern: string, path: string): boolean {
  const anchored = pattern.endsWith("$"); if (anchored) pattern = pattern.slice(0, -1);
  let row = new Array<boolean>(path.length + 1).fill(false); row[0] = true;
  for (const char of pattern) {
    const next = new Array<boolean>(path.length + 1).fill(false);
    if (char === "*") { next[0] = row[0]; for (let index = 1; index <= path.length; index++) next[index] = row[index] || next[index - 1]; }
    else for (let index = 1; index <= path.length; index++) next[index] = row[index - 1] && path[index - 1] === char;
    row = next;
  }
  return anchored ? row[path.length] : row.some(Boolean);
}
function parseRobots(body: string, status: number | null, now: number, headers: Record<string, string>): RobotsPolicy {
  const invalid = (issue: string): RobotsPolicy => ({ valid: false, issue, groups: [], cachedUntil: now + HOUR });
  if (status === 404) return { valid: true, issue: "explicit-robots-404-no-file", groups: [], cachedUntil: now + HOUR };
  if (status !== 200) return invalid("robots-policy-unavailable");
  if (/^\s*</.test(body) || /^\s*[\[{]/.test(body) || headers["content-type"]?.toLowerCase().includes("text/html")) return invalid("robots-returned-non-policy-content");
  const groups: RobotsPolicy["groups"] = []; let current: RobotsPolicy["groups"][number] | null = null, hasRules = false, recognized = 0;
  for (const raw of body.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const line = raw.split("#", 1)[0].trim(); if (!line) continue;
    const at = line.indexOf(":"); if (at < 0) continue;
    const key = line.slice(0, at).trim().toLowerCase(), value = line.slice(at + 1).trim();
    if (key === "user-agent") {
      if (!value || value.length > 128) return invalid("robots-invalid-user-agent");
      recognized++; if (!current || hasRules) { current = { agents: [], rules: [], delayMs: 1000 }; groups.push(current); hasRules = false; } current.agents.push(value.toLowerCase());
    } else if ((key === "allow" || key === "disallow") && current) {
      recognized++; hasRules = true; if (!value) continue;
      if (value.length > 2048 || !value.startsWith("/") && value !== "*") return invalid("robots-rule-outside-supported-path-grammar");
      current.rules.push({ allow: key === "allow", pattern: value });
    } else if (key === "crawl-delay" && current) {
      recognized++; hasRules = true; const seconds = Number(value);
      if (!Number.isFinite(seconds) || seconds < 0 || seconds > 86400) return invalid("robots-invalid-crawl-delay"); current.delayMs = Math.max(1000, Math.ceil(seconds * 1000));
    } else if (key === "sitemap") recognized++;
  }
  if (body.trim() && !recognized && body.split(/\r?\n/).some(line => line.trim() && !line.trim().startsWith("#"))) return invalid("robots-unrecognized-policy-content");
  const maxAge = /(?:^|,)\s*max-age=(\d+)/i.exec(headers["cache-control"] ?? "");
  const ttl = /no-cache|no-store/i.test(headers["cache-control"] ?? "") ? 0 : maxAge ? Math.min(DAY, Number(maxAge[1]) * 1000) : DAY;
  return { valid: true, issue: "robots-policy-parsed", groups, cachedUntil: now + ttl };
}
function policyFor(policy: RobotsPolicy, path: string): { allow: boolean; delayMs: number } {
  if (!policy.valid) return { allow: false, delayMs: 1000 };
  const score = (agents: string[]): number => Math.max(-1, ...agents.map(agent => agent === "*" ? 0 : PRODUCT.toLowerCase().includes(agent) ? agent.length : -1));
  const specificity = Math.max(-1, ...policy.groups.map(group => score(group.agents)));
  const groups = policy.groups.filter(group => score(group.agents) === specificity && specificity >= 0);
  const rules = groups.flatMap(group => group.rules).filter(rule => ruleMatches(rule.pattern, path));
  const longest = Math.max(-1, ...rules.map(rule => rule.pattern.replaceAll("*", "").replace(/\$$/, "").length));
  return { allow: !rules.length || rules.some(rule => rule.allow && rule.pattern.replaceAll("*", "").replace(/\$$/, "").length === longest), delayMs: Math.max(1000, ...groups.map(group => group.delayMs)) };
}
function validPolicyRecord(value: PolicyRecord, transport: string, time: number): boolean {
  const policy = value?.policy;
  return value?.schemaVersion === 1 && value.transport === transport && /^[a-f0-9]{64}$/.test(value.responseSha256) &&
    Number.isSafeInteger(value.responseBytes) && value.responseBytes >= 0 && value.responseBytes <= MAX_ROBOTS &&
    Number.isFinite(Date.parse(value.checkedAt)) && Boolean(policy) && typeof policy.valid === "boolean" && typeof policy.issue === "string" &&
    Number.isSafeInteger(policy.cachedUntil) && policy.cachedUntil > time && policy.cachedUntil <= time + DAY && Array.isArray(policy.groups) && policy.groups.length <= 8192 &&
    policy.groups.every(group => Array.isArray(group.agents) && group.agents.length <= 8192 && group.agents.every(agent => typeof agent === "string" && agent.length > 0 && agent.length <= 128) &&
      Number.isSafeInteger(group.delayMs) && group.delayMs >= 1000 && group.delayMs <= DAY && Array.isArray(group.rules) && group.rules.length <= 8192 &&
      group.rules.every(rule => typeof rule.allow === "boolean" && typeof rule.pattern === "string" && rule.pattern.length <= 2048 && (rule.pattern.startsWith("/") || rule.pattern === "*")));
}
function unavailable(availability: H1Availability): boolean { return !["full_description", "summary_only"].includes(availability); }
function retryAt(headers: Record<string, string>, now: number, minimum: number): number | null {
  const value = headers["retry-after"]?.trim(); if (!value) return now + minimum;
  let at: number;
  if (/^\d+$/.test(value)) { const seconds = Number(value); at = now + seconds * 1000; if (!Number.isSafeInteger(seconds)) return null; }
  else at = Date.parse(value);
  if (!Number.isFinite(at) || Math.abs(at) > 8640000000000000) return value && /^\d+$/.test(value) ? null : now + minimum;
  return Math.max(now + minimum, at);
}
export const anonymousH1Http: H1HttpAdapter = async (url, request) => {
  const response = await fetch(url, { method: "GET", headers: request.headers, signal: request.signal, redirect: "manual", credentials: "omit" });
  const parts: Uint8Array[] = []; let bytes = 0, truncated = false;
  const reader = response.body?.getReader();
  if (reader) try {
    for (;;) { const next = await reader.read(); if (next.done) break; const left = request.maxBytes - bytes;
      if (next.value.length > left) { if (left > 0) parts.push(next.value.slice(0, left)); bytes += Math.max(0, left); truncated = true; await reader.cancel(); break; }
      parts.push(next.value); bytes += next.value.length;
    }
  } finally { reader.releaseLock(); }
  const body = new Uint8Array(bytes); let offset = 0; for (const part of parts) { body.set(part, offset); offset += part.length; }
  return { status: response.status, headers: Object.fromEntries(response.headers), body, truncated, finalUrl: response.url };
};

/** Anonymous known-ID reference collection; never authentication or shared corpus ingestion. */
export async function collectH1Reports(input: H1CollectInput, runtime: H1CollectorRuntime = {}): Promise<H1CollectResult> {
  if (!input || typeof input !== "object") throw new Error("Collector input required");
  if (!runtime.transport && (runtime.now || runtime.sleep || runtime.stateDirectory)) throw new Error("Clock/state/transport overrides are host-test-only");
  const now = runtime.now ?? Date.now, sleep = runtime.sleep ?? (milliseconds => Bun.sleep(milliseconds)), transport = runtime.transport ?? anonymousH1Http;
  const current = (): number => { const value = now(); if (!Number.isSafeInteger(value) || value < 0 || value > 8640000000000000) throw new Error("Invalid collector clock"); return value; };
  const timeoutMs = integer(input.timeoutMs, 10000, 30000, "HTTP timeout", 1), maximumMs = integer(input.maxTotalMs, 120000, 900000, "collector time budget"), maxRequests = integer(input.maxRequests, 33, 33, "request budget");
  const all = candidates(input), offset = integer(input.offset, 0, all.length, "known-index offset", 0), limit = integer(input.limit, 32, 32, "report limit"), selected = all.slice(offset, offset + limit);
  const cacheDir = directory(input.cacheDir ?? "research/corpus/hackerone-cache"), auditDir = directory(join(cacheDir, "collector")), store = new H1Store({ directory: cacheDir });
  const stateDir = directory(runtime.stateDirectory ?? ".state/h1-collector"), db = new Database(inside(join(stateDir, "state.sqlite")), { create: true });
  db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS host_state(host TEXT PRIMARY KEY,next_at INTEGER NOT NULL,interval_ms INTEGER NOT NULL,interval_until INTEGER NOT NULL,blocked INTEGER NOT NULL,blocked_until INTEGER,reason TEXT); CREATE TABLE IF NOT EXISTS report_state(id TEXT PRIMARY KEY,next_at INTEGER);");
  db.query("INSERT OR IGNORE INTO host_state VALUES(?,0,1000,0,0,NULL,NULL)").run(HOST);
  const result: H1CollectResult = { schemaVersion: 1, kind: "bounded-hackerone-public-reference-collection", transport: runtime.transport ? "synthetic-test" : "anonymous-http", requests: 0, maxRequests,
    selectedReportIds: selected.map(candidate => candidate.id), selection: { totalKnownIds: all.length, offset, limit, omittedIds: Math.max(0, all.length - selected.length), nextOffset: offset + selected.length < all.length ? offset + selected.length : null },
    stopReason: null, robotsReceipt: null, records: [], artifact: join(auditDir, `${newId("collection")}.json`), rights: "private-public-reference-only; no-shared-db-or-skill-publication",
    limitations: ["Only explicit known IDs/URLs or an operator-declared public local index are selected. No website enumeration, auth, cookies, GraphQL, browser profile or challenge bypass is attempted.",
      "All fetches are one-shot manual-redirect HTTPS GETs to the fixed HackerOne host. Unavailable policies are not treated as allow-all; robots404 is an explicit no-file case.",
      "Content/license availability is recorded honestly. Unknown-license text stays private reference data; no shared knowledge DB or skill publication is performed.",
      "Cache-only reads are the default harness behavior; this explicit collector is an independently bounded network operation. Synthetic adapters are never live HackerOne evidence."] };
  const started = current();
  const host = () => db.query("SELECT * FROM host_state WHERE host=?").get(HOST) as { next_at: number; interval_ms: number; interval_until: number; blocked: number; blocked_until: number | null; reason: string | null };
  const block = (reason: string, at: number | null): void => { db.query("UPDATE host_state SET blocked=1,blocked_until=?,reason=? WHERE host=?").run(at, reason, HOST); };
  const eligibleNetwork = (): boolean => { const row = host(); return !row.blocked || Boolean(input.retryUnavailable && row.blocked_until !== null && current() >= row.blocked_until); };
  const fetchOne = async (url: string, maxBytes: number, delayMs: number): Promise<{ status: number | null; headers: Record<string, string>; body: Uint8Array; error: { code: string; message: string } | null; truncated: boolean }> => {
    const parsed = new URL(url);
    if (parsed.origin !== ORIGIN || parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname !== "/robots.txt" && !/^\/reports\/[1-9][0-9]{0,19}\.json$/.test(parsed.pathname)) throw new Error("Collector destination is outside fixed public endpoints");
    if (result.requests >= maxRequests) throw new Error("request-budget-exhausted");
    for (;;) {
      const delay = db.transaction(() => { const time = current(), row = host();
        if (row.blocked && !(input.retryUnavailable && row.blocked_until !== null && time >= row.blocked_until)) throw new Error("host-backoff");
        const permittedAt = Math.max(row.next_at, row.next_at - row.interval_ms + delayMs);
        if (time < permittedAt) return permittedAt - time;
        const interval = Math.max(1000, delayMs, row.interval_until > time ? row.interval_ms : 1000);
        db.query("UPDATE host_state SET next_at=?,interval_ms=?,interval_until=?,blocked=0,blocked_until=NULL,reason=NULL WHERE host=?").run(time + interval, interval, time + DAY, HOST); return 0;
      }).immediate();
      if (!delay) break;
      if (current() - started + delay >= maximumMs) throw new Error("wait-budget-exhausted"); await sleep(delay);
    }
    if (current() - started >= maximumMs) throw new Error("collector-time-budget-exhausted");
    result.requests++; const controller = new AbortController(); let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const response = await Promise.race([transport(url, { headers: { "User-Agent": USER_AGENT, Accept: "application/json,text/plain;q=0.8" }, signal: controller.signal, maxBytes }),
        new Promise<never>((_resolve, reject) => { timer = setTimeout(() => { controller.abort(); reject(new Error("bounded-http-timeout")); }, Math.min(timeoutMs, maximumMs - (current() - started))); })]);
      if (!Number.isInteger(response.status) || response.status < 100 || response.status > 599 || !(response.body instanceof Uint8Array) || response.finalUrl && response.finalUrl !== url) throw new Error("invalid-or-redirected-adapter-response");
      return { status: response.status, headers: safeHeaders(response.headers), body: response.body.slice(0, maxBytes), error: null, truncated: Boolean(response.truncated || response.body.length > maxBytes) };
    } catch (error) { return { status: null, headers: {}, body: new Uint8Array(), error: { code: error instanceof Error && error.message === "bounded-http-timeout" ? "TIMEOUT" : "TRANSPORT_ERROR", message: "Anonymous source transport was unavailable; no report content was inferred." }, truncated: false }; }
    finally { if (timer !== undefined) clearTimeout(timer); }
  };
  const nextAttempt = (record: H1FetchRecord): number | null => {
    const saved = db.query("SELECT next_at FROM report_state WHERE id=?").get(record.reportId) as { next_at: number | null } | null;
    return saved ? saved.next_at : Number.isFinite(Date.parse(record.checkedAt)) ? Date.parse(record.checkedAt) + DAY : null;
  };
  try {
    let policyRecord: PolicyRecord | null = null;
    for (const candidate of selected) {
      const cached = store.latest(candidate.id);
      if (cached && (!unavailable(cached.availability) ? !input.refresh : !input.retryUnavailable || nextAttempt(cached) === null || current() < nextAttempt(cached)!)) {
        const next = unavailable(cached.availability) ? nextAttempt(cached) : null;
        result.records.push({ reportId: candidate.id, action: "cached", availability: cached.availability, recordId: cached.recordId, nextAttemptAt: next === null ? null : new Date(next).toISOString(), reason: unavailable(cached.availability) ? "unavailable-cache-requires-explicit-retry-and-due-time" : "available-cache-reused" }); continue;
      }
      if (!eligibleNetwork()) { result.stopReason = host().reason ?? "host-backoff"; break; }
      if (!policyRecord) {
        const latestPath = join(auditDir, "robots-latest.json");
        try { const latest = JSON.parse(boundedText(latestPath, 4096)) as { path: string; sha256: string }; const bytes = boundedText(latest.path, MAX_ROBOTS * 4); if (sha256(bytes) !== latest.sha256) throw new Error("robot-cache-integrity"); const value = JSON.parse(bytes) as PolicyRecord; if (validPolicyRecord(value, result.transport, current())) { policyRecord = value; result.robotsReceipt = latest.path; } }
        catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
        if (!policyRecord) {
          const response = await fetchOne(`${ORIGIN}/robots.txt`, MAX_ROBOTS, 1000); let body = "";
          try { body = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(response.body); } catch { response.error = { code: "INVALID_UTF8", message: "Robots policy is not valid UTF-8 text" }; }
          const policy = response.error || response.truncated ? { valid: false, issue: "robots-policy-incomplete", groups: [], cachedUntil: current() + HOUR } : parseRobots(body, response.status, current(), response.headers);
          policyRecord = { schemaVersion: 1, id: newId("robots"), checkedAt: new Date(current()).toISOString(), statusCode: response.status, transport: result.transport,
            responseSha256: sha256(response.body), responseBytes: response.body.length, headers: response.headers, policy };
          const path = join(auditDir, "policies", `${policyRecord.id}.json`), bytes = JSON.stringify(policyRecord, null, 2) + "\n";
          writeExclusive(path, bytes); writeJson(latestPath, { path, sha256: sha256(bytes) }); result.robotsReceipt = path;
          if (!policy.valid) { result.stopReason = policy.issue; block(policy.issue, retryAt(response.headers, current(), response.status === 401 || response.status === 403 ? DAY : HOUR)); break; }
        }
      }
      const endpoint = `/reports/${candidate.id}.json`, permission = policyFor(policyRecord.policy, endpoint);
      if (!permission.allow) { result.stopReason = "robots-disallow-or-unknown-policy"; block(result.stopReason, policyRecord.policy.cachedUntil); break; }
      const response = await fetchOne(ORIGIN + endpoint, MAX_BODY, permission.delayMs); let body = "", error = response.error;
      try { body = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(response.body); } catch { error = { code: "INVALID_UTF8", message: "Source body is not valid UTF-8; no text representation was fabricated" }; }
      if (response.truncated) error = { code: "BODY_LIMIT", message: "Source response exceeded the1MiB body budget; no complete report was inferred" };
      const normalized = normalizeH1Report(candidate.id, { body, fetch: { url: ORIGIN + endpoint, checkedAt: new Date(current()).toISOString(), statusCode: response.status,
        contentType: response.headers["content-type"], ...(error ? { error } : {}), transport: result.transport, knownPublicId: candidate.knownPublic, ...(candidate.indexMetadata ? { indexMetadata: candidate.indexMetadata } : {}) } });
      const fetchAudit = { schemaVersion: 1, id: newId("fetch"), reportId: candidate.id, url: ORIGIN + endpoint, checkedAt: normalized.access.checkedAt, statusCode: response.status,
        headers: response.headers, transport: result.transport, originalBodySha256: sha256(response.body), originalBodyBytes: response.body.length, truncated: response.truncated, error,
        knownPublicIdBasis: candidate.knownPublic ? "operator-supplied-public-index-csv" : "not-asserted-from-ID-alone", indexSha256: candidate.indexSha256 ?? null };
      writeExclusive(join(auditDir, "fetches", `${fetchAudit.id}.json`), JSON.stringify(fetchAudit, null, 2) + "\n");
      const stored = store.recordFetch({ reportId: candidate.id, normalized, ...(error?.code === "INVALID_UTF8" ? {} : { raw: response.body }) });
      const due = unavailable(normalized.availability) ? retryAt(response.headers, current(), response.status === 429 || response.status !== null && response.status >= 500 || error ? HOUR : DAY) : null;
      db.query("INSERT INTO report_state(id,next_at) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET next_at=excluded.next_at").run(candidate.id, due);
      result.records.push({ reportId: candidate.id, action: "fetched", availability: normalized.availability, recordId: stored.recordId, nextAttemptAt: due === null ? null : new Date(due).toISOString(), reason: normalized.warnings[0] ?? null });
      if (["blocked", "rate_limited", "js_required", "redirected", "transport_error"].includes(normalized.availability)) { result.stopReason = normalized.availability; block(result.stopReason, due); break; }
    }
  } catch (error) {
    if (error instanceof Error && ["request-budget-exhausted", "wait-budget-exhausted", "collector-time-budget-exhausted", "host-backoff"].includes(error.message)) result.stopReason = error.message === "host-backoff" ? host().reason ?? "host-backoff" : error.message;
    else throw error;
  } finally { db.close(); }
  const seen = new Set(result.records.map(record => record.reportId));
  for (const candidate of selected) if (!seen.has(candidate.id)) result.records.push({ reportId: candidate.id, action: "skipped", availability: null, recordId: null, nextAttemptAt: null, reason: result.stopReason ?? "not-selected-for-network" });
  writeJson(result.artifact, result); return result;
}
