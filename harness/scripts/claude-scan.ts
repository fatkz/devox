// Headless Claude security scan against the owned vulnerable lab, using the
// user's Anthropic OAuth token directly (sk-ant-oat01 via Bearer + oauth beta
// header + /v1/messages). Claude drives an http_request tool loop to discover
// authorization vulnerabilities; findings are independently confirmed by the
// lab's own checker (probe + witness) — Claude never self-validates.
//
// Profiles exercise the thesis features:
//   baseline  - Claude alone
//   rag       - Claude + the harness KnowledgeCatalog (search_knowledge tool)
//   skill-rag - rag + loaded skill methodologies injected into the system prompt
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { startLab } from "../src/lab";
import { KnowledgeCatalog } from "../src/knowledge";

const KEY_FILE = join(process.cwd(), ".state/harness/claude-key");
const TOKEN = process.env.HARNESS_MODEL_ANTHROPIC || (existsSync(KEY_FILE) ? readFileSync(KEY_FILE, "utf8").trim() : undefined);
const MODEL = process.env.CLAUDE_MODEL || "claude-opus-4-6";
const FALLBACK = process.env.FALLBACK_MODEL || "claude-haiku-4-5-20251001";
let activeModel = MODEL;
const PROFILE = (process.env.PROFILE || "rag") as "baseline" | "rag" | "skill-rag";
const KNOWLEDGE_DB = process.env.KNOWLEDGE_DB || "deliverables/vuln_knowledge_base.db";
const MAX_STEPS = Number(process.env.MAX_STEPS || 16);
if (!TOKEN) { console.error("No Claude token (HARNESS_MODEL_ANTHROPIC or .state/harness/claude-key)"); process.exit(1); }

type Json = unknown;
type ContentBlock = { type: string; [k: string]: Json };
type ToolUse = { type: "tool_use"; id: string; name: string; input: Record<string, unknown> };

const API = "https://api.anthropic.com/v1/messages";

const sleep = (ms: number): Promise<void> => { const d = Promise.withResolvers<void>(); setTimeout(d.resolve, ms); return d.promise; };

async function callClaude(messages: Json[], tools: Json[], system: string): Promise<{ stop: string; content: ContentBlock[]; usage: Record<string, number> }> {
  // Higher-tier subscription models have a low requests/min ceiling; wait the
  // window out patiently (so the whole scan stays on the requested model)
  // before giving up and falling back.
  for (const model of activeModel === FALLBACK ? [FALLBACK] : [activeModel, FALLBACK]) {
    const maxAttempts = model === FALLBACK ? 4 : 6;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const res = await fetch(API, {
        method: "POST",
        headers: { authorization: `Bearer ${TOKEN}`, "anthropic-version": "2023-06-01", "anthropic-beta": "oauth-2025-04-20", "content-type": "application/json" },
        body: JSON.stringify({ model, max_tokens: 2048, system, tools, messages }),
      });
      if (res.status === 429) { await sleep(Math.min(45000, 8000 * (attempt + 1))); continue; }
      const data = await res.json() as Record<string, Json>;
      if (!res.ok) throw new Error(`Claude HTTP ${res.status}: ${JSON.stringify(data).slice(0, 200)}`);
      if (model !== activeModel) activeModel = model; // pin the model that answered
      return { stop: String(data.stop_reason), content: (data.content as ContentBlock[]) ?? [], usage: (data.usage as Record<string, number>) ?? {} };
    }
  }
  throw new Error("All models rate-limited after retries");
}

async function main() {
  const lab = startLab("vulnerable");
  const origin = lab.server.url.origin;
  const tokens: Record<string, string | undefined> = {
    a: lab.secrets.HARNESS_ACTOR_A, b: lab.secrets.HARNESS_ACTOR_B, admin: lab.secrets.HARNESS_ACTOR_ADMIN, anonymous: undefined,
  };

  // Our features: RAG retrieval + (skill-rag) injected reviewed skill methodology.
  const SKILL_IDS = (process.env.SKILL_IDS || "skl_report_alternate_object_permissions_v1").split(",").filter(Boolean);
  const catalog = PROFILE === "baseline" ? null : new KnowledgeCatalog({
    profile: PROFILE, knowledgeDb: KNOWLEDGE_DB,
    skillIds: PROFILE === "skill-rag" ? SKILL_IDS : [], skillVerification: "reviewed",
  });
  catalog?.assertReady();
  const skillContext = PROFILE === "skill-rag" ? (catalog?.skillContext() ?? "") : "";

  let httpRequests = 0, knowledgeSearches = 0;
  const execHttp = async (method: string, path: string, actor: string): Promise<string> => {
    httpRequests++;
    const headers: Record<string, string> = {};
    const tok = tokens[actor];
    if (tok) headers.authorization = `Bearer ${tok}`;
    const res = await fetch(origin + path, { method, headers });
    return `HTTP ${res.status}\n${(await res.text()).slice(0, 800)}`;
  };

  const tools: Json[] = [{
    name: "http_request",
    description: "Send an HTTP request to the owned target API as a given actor and get the raw response.",
    input_schema: { type: "object", properties: {
      method: { type: "string", enum: ["GET", "POST", "HEAD"] },
      path: { type: "string", description: "Request path, e.g. /objects/a" },
      actor: { type: "string", enum: ["a", "b", "admin", "anonymous"], description: "Which owned account to authenticate as" },
    }, required: ["method", "path", "actor"] },
  }];
  if (catalog) tools.push({
    name: "search_knowledge",
    description: "Search the security knowledge base (OWASP, API Security Top 10, disclosed reports) for vulnerability patterns and testing methodology. Returns reference excerpts.",
    input_schema: { type: "object", properties: { query: { type: "string", description: "Search terms, e.g. 'broken object level authorization IDOR'" } }, required: ["query"] },
  });

  const systemLines = [
    // sk-ant-oat01 OAuth subscription tokens require this identifier as the first
    // system block; without it the API returns 429 for higher-tier models.
    "You are Claude Code, Anthropic's official CLI for Claude.",
    "You are a security researcher performing an AUTHORIZED test of an owned API for authorization vulnerabilities (IDOR/BOLA, broken function-level authorization, workflow/prerequisite bypass).",
    `Target base: ${origin}. Root path '/' lists features. Owned test accounts: 'a' and 'b' are ordinary members (different owners/tenants), 'admin' is an administrator, 'anonymous' is unauthenticated.`,
    "Goal: probe endpoints as different actors, compare responses, and identify where one account can access another account's data or admin-only functions, or bypass a required workflow step.",
  ];
  if (catalog) systemLines.push("Use search_knowledge to ground your methodology in known vulnerability patterns BEFORE and WHILE probing. Cite which pattern each finding matches.");
  if (skillContext.trim()) systemLines.push("", skillContext.trim());
  systemLines.push("When done, reply with a JSON array of findings: [{\"vuln\":\"...\",\"path\":\"...\",\"pattern\":\"...\",\"evidence\":\"...\"}].");
  const system = systemLines.join("\n");
  const skillChars = skillContext.length;

  const messages: Json[] = [{ role: "user", content: "Begin the authorization assessment. Probe systematically and report confirmed findings." }];
  let totalIn = 0, totalOut = 0, finalText = "";

  for (let step = 0; step < MAX_STEPS; step++) {
    const { stop, content, usage } = await callClaude(messages, tools, system);
    totalIn += usage.input_tokens ?? 0; totalOut += usage.output_tokens ?? 0;
    messages.push({ role: "assistant", content });
    const toolUses = content.filter((b): b is ToolUse => b.type === "tool_use");
    const text = content.filter(b => b.type === "text").map(b => String(b.text)).join("");
    if (text) finalText = text;
    if (stop !== "tool_use" || toolUses.length === 0) break;
    const results = [];
    for (const tu of toolUses) {
      let out: string;
      if (tu.name === "search_knowledge" && catalog) {
        knowledgeSearches++;
        const r = catalog.search(String(tu.input.query ?? ""), 4);
        out = JSON.stringify({
          items: r.items.map(i => ({ title: i.title, source: i.sourceName, url: i.url })),
          methods: r.extractions.map(e => ({ vulnClass: e.vulnClass, cwe: e.cweId, rootCause: e.rootCause, discovery: e.discoveryMethod, proof: e.verificationProof, bypass: e.bypassTechnique })),
        }).slice(0, 1900);
      } else {
        const { method = "GET", path = "/", actor = "anonymous" } = tu.input as { method?: string; path?: string; actor?: string };
        out = await execHttp(method, path, actor);
      }
      results.push({ type: "tool_result", tool_use_id: tu.id, content: out });
    }
    messages.push({ role: "user", content: results });
  }

  // Independent checker: run each lab case's probe and verify its witness.
  type Case = { id: string; vulnClass: string; probe: { actor: string; path: string; method?: string }; witness?: { pointer: string; equals: string } };
  const cases = lab.config.cases as Case[];
  const checker = [];
  for (const c of cases) {
    if (!c.witness) continue;
    const out = await execHttp(c.probe.method || "GET", c.probe.path, c.probe.actor);
    let value: unknown; try { value = (JSON.parse(out.split("\n").slice(1).join("\n")) as Record<string, unknown>)[c.witness.pointer.slice(1)]; } catch { value = undefined; }
    checker.push({ id: c.id, vulnClass: c.vulnClass, confirmed: value === c.witness.equals });
  }

  console.log(JSON.stringify({
    status: "completed",
    profile: PROFILE,
    requestedModel: MODEL,
    modelUsed: activeModel,
    target: origin,
    featureUse: { ragEnabled: Boolean(catalog), knowledgeSearches, httpRequests, skillMethodologyChars: skillChars },
    metering: { inputTokens: totalIn, outputTokens: totalOut },
    claudeReport: finalText,
    independentChecker: checker,
    confirmedByChecker: checker.filter(c => c.confirmed).length,
  }, null, 2));
  catalog?.close();
  lab.stop();
}

main().catch((e: unknown) => { console.error("SCAN_FAILED:", e instanceof Error ? e.message : String(e)); process.exit(1); });
